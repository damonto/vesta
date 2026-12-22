GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile Non-confidential

# eUICC for Consumer and IoT Devices Protection Profile Version 2.1

# 3 February 2025

### Security Classification: Non-Confidential

Access to and distribution of this document is restricted to the persons permitted by the security classification. This document is subject to copyright protection. This document is to be used only for the purposes for which it has been supplied and information contained in it must not be disclosed or in any other way made available, in whole or in part, to persons other than those permitted under the security classification without the prior written approval of the Association.

### Copyright Notice

Copyright © 2025 GSM Association **Disclaimer** The GSMA makes no representation, warranty or undertaking (express or implied) with respect to and does not accept any responsibility for, and hereby disclaims liability for the accuracy or completeness or timeliness of the information contained in this document. The information contained in this document may be subject to change without prior notice. **Compliance Notice** The information contain herein is in full compliance with the GSMA Antitrust Compliance Policy. This Permanent Reference Document is classified by GSMA as an Industry Specification, as such it has been developed and is maintained by GSMA in accordance with the provisions set out GSMA AA.35 - Procedures for Industry Specifications.

V2.1 Page 1 of 172

|||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile|Non-confidential|
|---|---|---|---|
||Contents Figures Tables 0.1 References|0.2 Definition of Terms 0.3 Abbreviations|5 6 8 11 16|
|1|1.1|Introduction Protection Profile identification|19 19|
||1.2|TOE overview|20|
||1.2.1|TOE type|21|
||1.2.2|TOE usage|25|
||1.2.3 1.2.4 1.2.5 1.3|TOE life-cycle Non-TOE HW/SW/FW Available to the TOE Protection Profile Usage High-level view of threats|25 28 35 35|
|2||Conformance Claims|40|
||2.1 2.2|CC Conformance Claims Conformance Claims to this PP|40 40|
||2.3|PP Conformance Claims|40|
|3||Security Problem Definition|41|
||3.1|Assets|41|
||3.1.1|User data|41|
||3.1.2|TSF data|42|
||3.2|Users / Subjects|45|
||3.2.1|Users|45|
||3.2.2|Subjects|46|
||3.3 3.3.1|Threats Unauthorized profile and platform management|47 48|
||3.3.2|Identity tampering|49|
||3.3.3|eUICC cloning|50|
||3.3.4 3.3.5|LPAd/IPAd impersonation Unauthorized access to the mobile network|50 51|
||3.3.6 3.4|Second level threats Organisational Security Policies|51 51|
||3.4.1|Life-cycle|51|
||3.5|Assumptions|52|
||3.5.1|Device assumptions|52|
||3.5.2|Miscellaneous|52|
|4|4.1 4.1.1|Security Objectives Security objectives for the TOE Platform support functions|53 53 53|
||4.1.2|eUICC proof of identity|54|
||4.1.3|Platform services|54|
||4.1.4|Data protection|54|
|V2.1|||Page 2 of 172|

Non-confidential

GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile
4.1.5 Connectivity	55
4.2 Security Objectives for the Operational Environment	56
4.2.1 Actors	56
4.2.2 Platform	57
4.2.3 Profile	59
4.3 Security Objectives Rationale	60
4.3.1 Threats	60
4.3.2 Organisational Security Policies	62
4.3.3 Assumptions	63
4.3.4 SPD and Security Objectives	63
5 Extended requirements	65
6 Security Requirements	65
6.1 Security Functional Requirements	65
6.1.1 Introduction	65
6.1.2 Identification and authentication	70
6.1.3 Communication	75
6.1.4 Security Domains	82
6.1.5 Platform Services	85
6.1.6 Security management	88
6.1.7 Mobile Network authentication	93
6.2 Security Assurance Rationale	94
6.2.1 Refinements regarding Architectural design (ADV_ARC.1)	95
6.3 Security Requirements Rationale	96
6.3.1 Objectives	96
6.3.2 Rationale tables of Security Objectives and SFRs	98
6.3.3 Dependencies	99
6.3.4 Rationale for the Security Assurance Requirements	103
7 LPAe PP-Module	104
7.1 Introduction	104
7.1.1 PP-Module Identification	104
7.1.2 Base-PP	105
7.1.3 TOE Overview	105
7.1.4 Summary of the security problem	107
7.2 Consistency Rationale	108
7.3 Conformance Claims	109
7.3.1 Conformance Claims to this PP	110
7.4 Security Problem Definition	110
7.4.1 Assets	110
7.4.2 Users / Subjects	111
7.4.3 Threats	112
7.4.4 Assumptions	113
7.4.5 Organisational Security Policies	114
7.5 Security Objectives	114
7.5.1 Security Objectives for the TOE	114
7.5.2 Security Objectives for the Operational Environment	115
V2.1

Non-confidential

GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile
7.5.3 Security Objectives Rationale	115
7.6 Extended Requirements	118
7.6.1 Void	118
7.7 Security Requirements	118
7.7.1 Security Functional Requirements	118
7.7.2 Security Assurance Requirements	128
7.7.3 Security Requirements Rationale	129
8 LPAe PP-configuration	131
8.1 Introduction	131
8.1.1 Reference	131
8.1.2 TOE Overview	132
8.2 Components statement	132
8.3 Conformance statement	132
8.4 SAR statement	132
8.5 Consistency Rationale	133
9 IPAe PP-module	134
9.1 Introduction	134
9.1.1 PP-Module Identification	134
9.1.2 Base-PP	134
9.1.3 TOE Overview	134
9.1.4 Summary of the security problem	137
9.2 Consistency Rationale	138
9.3 Conformance Claims	139
9.3.1 Conformance Claims to this PP	139
9.4 Security Problem Definition	140
9.4.1 Assets	140
9.4.2 Users / Subjects	141
9.4.3 Threats	141
9.4.4 Assumptions	143
9.4.5 Organisational Security Policies	143
9.5 Security Objectives	143
9.5.1 Security Objectives for the TOE	143
9.5.2 Security Objectives for the Operational Environment	144
9.5.3 Security Objectives Rationale	144
9.6 Extended Requirements	147
9.6.1 Void	147
9.7 Security Requirements	147
9.7.1 Security Functional Requirements	147
9.7.2 Security Assurance Requirements	158
9.7.3 Security Requirements Rationale	158
10 IPAe PP-configuration	161
10.1 Introduction	161
10.1.1 Reference	161
10.1.2 TOE Overview	162
10.2 Components statement	162
V2.1

Non-confidential

|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile|||
|---|---|---|
|10.3|Conformance statement|162|
|10.4|SAR statement|162|
|10.5|Consistency Rationale|163|
|11 Dual LPAe and IPAe PP-configuration||164|
|11.1.1|Introduction|164|
|11.1.2|Reference|164|
|11.1.3|TOE Overview|164|
|11.2|Components statement|164|
|11.3|Conformance statement|165|
|11.4|SAR statement|165|
|11.5|Consistency Rationale|166|
|Annex A|PP Module OS Update|168|
|A.1|Scope|168|
|A.2|Security Problem Definition (SPD)|168|
|A.2.1|Assets|168|
|A.2.2|Security Aspects|168|
|A.2.3|Threats|168|
|A.2.4|Subjects|169|
|A.3|Security Objectives|169|
|A.3.1|Security Objectives for the TOE|169|
|A.3.2|Security Objectives for the Operational Environment|170|
|A.3.3|Security Objectives Rationale|170|
|Annex B|Annex B Document Management|172|
|B.1|Document History|172|
|B.2|Other Information|172|

# Figures

**Figure 1 Scope of the TOE based on [PP0084]**........................................................................ 21

**Figure 2 Scope of the TOE based on [PP0117]**....................................................................... 22

**Figure 3 TOE life-cycle – TOE delivery compared to the [PP0084]**........................................ 26

**Figure 4 TOE lifecycle – TOE delivery compared to the [PP0117]**.......................................... 27

**Figure 5 TOE interfaces based on [PP0084]**............................................................................ 28

**Figure 6 TOE interfaces based on [PP0117]**............................................................................ 29

**Figure 7 Remote SIM Provisioning System, LPA in the Device**.............................................. 33

**Figure 8 Remote SIM Provisioning System, IPA in the IoT Device**......................................... 34

**Figure 9 “First-level” threats (1)**............................................................................................... 36

**Figure 10 “First-level” threats (2)**............................................................................................. 37

**Figure 11 “Second Level Threats”**............................................................................................ 38

**Figure 12 Secure Channel Protocol Information flow control SFP**......................................... 66

**Figure 13 Platform services information flow control SFP**..................................................... 66

**Figure 14: ISD-R content access control SFP**.......................................................................... 67

V2.1 Page 5 of 172

**Figure 15 Void**............................................................................................................................ 67

**Figure 16 ECASD access control SFP**...................................................................................... 68

**Figure 17 Scope of the TOE**.................................................................................................... 105

**Figure 18 TOE interfaces**......................................................................................................... 106

**Figure 19 Remote SIM Provisioning System, LPA in the eUICC**........................................... 107

**Figure 20: LPAe Information flow control SFP**...................................................................... 119

**Figure 21 Scope of the TOE**.................................................................................................... 135

**Figure 22 TOE interfaces**......................................................................................................... 136

**Figure 23 IPAe remote provisioning infrastructure**............................................................... 137

**Figure 24 IPAe Information flow control SFP**......................................................................... 148

# Tables

**Table 1 Threats and Security Objectives – Coverage**............................................................. 64

**Table 2 Void**................................................................................................................................ 64

**Table 3 OSPs and Security Objectives – Coverage**................................................................. 64

**Table 4 Void**................................................................................................................................ 64

**Table 5 Assumptions and Security Objectives for the Operational Environment – Coverage**

.................................................................................................................................................... 64

**Table 6 Void**................................................................................................................................ 64

**Table 7 Definition of the security attributes**............................................................................. 70

**Table 8 Security Objectives and SFRs – Coverage**................................................................. 99

**Table 9 Void**................................................................................................................................ 99

**Table 10 SFRs Dependencies**................................................................................................. 102

**Table 11 SARs Dependencies**................................................................................................. 103

**Table 12 Threats and Security Objectives – Coverage**......................................................... 117

**Table 13 Void**............................................................................................................................ 117

**Table 14 Assumptions and Security Objectives for the Operational Environment – Coverage**

.................................................................................................................................................. 118

**Table 15 Void**............................................................................................................................ 118

**Table 16 Definition of the security attributes of LPAe module**............................................. 119

**Table 17 Security Objectives and SFRs – Coverage**............................................................. 130

**Table 18 Void**............................................................................................................................ 130

**Table 19 SFRs Dependencies**................................................................................................. 131

**Table 20 Threats and Security Objectives-Coverage**.......................................................... 146

**Table 21 Void**............................................................................................................................ 146

**Table 22 Assumptions and Security Objectives for the Operational Environment – Coverage**

.................................................................................................................................................. 147

**Table 23 Void**............................................................................................................................ 147

V2.1 Page 6 of 172

**Table 24 Definition of the security attributes of IPAe module**.............................................. 148

**Table 25 Security Objectives and SFRs – Coverage**............................................................. 160

**Table 26 Void**............................................................................................................................ 160

**Table 27 SFRs Dependencies**................................................................................................. 161

V2.1 Page 7 of 172

# 0.1 References

|Ref No.|Doc Reference|Title|
|---|---|---|
|[1]|PP-JCS|Java Card™ System-Open Configuration Protection Profile, version 3.0.5, December 2017, BSI-CC-PP-0099-2017.|
|[2]|PP0084|Security IC Platform Protection Profile with Augmentation Packages version 1.0, February 2014, BSI-CC-PP-0084-2014.|
|[3]|SGP.02|Remote Provisioning Architecture for Embedded UICC Technical Specification-Version 2.0, October 2014 - Version 3.0, June 2015 - Version 4.2, July 2020 - Version 4.3, January 2023 References to [3] in this PP may be interpreted as any of the three versions of this document. References to [3] version 2.0 (respectively [3] version 3.0 ) shall be interpreted as only the version 2.0 (respectively 3.0 ) of the document.|
|[4]|PP-USIM|(U)SIM Java Card Platform Protection Profile Basic and SCWS Configurations, version 2.0.2, July 2010, ANSSI-CC-PP-2010/05.|
|[5]|GP- SecurityGuideline s- BasicApplications|GlobalPlatform Card Composition Model Security Guidelines for Basic Applications, version 2.0, December 2014 – ref. GPC_GUI_050.|
|[6]|ETSI_TS_102221|ETSI TS 102 221 - Smart Cards; UICC-Terminal interface; Physical and logical characteristics (Release 9).|
|[7]|JIL-CC forIC|Joint Interpretation Library – The application of CC to integrated circuits, version 3.0, February 2009.|
|[8]|Void|Void|
|[9]|Void|Void|
|[10]|Void|Void|

V2.1 Page 8 of 172

|[11]|GlobalPlatform_C ard_Specification|GlobalPlatform Card Specification v2.3 including • Card Confidential Card Content Management Card Specification v2.3 - Amendment A v1.1; • Card Remote Application Management over HTTP Card Specification v2.2 – Amendment B v1.1.3; • Card Technology Contactless Services Card Specification v2.3 - Amendment C v1.2; • Card Technology Secure Channel Protocol '03' Card Specification v2.2 – Amendment D V1.1.1; • Secure Channel Protocol ‘11’ Card Specification v.2.2 – Amendment F V1.0.|
|---|---|---|
|[12]|SCP80|ETSI TS 102 225 - Secured packet structure for UICC based applications, version 9.0.0, release 9, April 2010. ETSI TS 102 226 - Remote APDU structure for UICC based applications, version 12.0.0, release 9, February 2015.|
|[13]|SCP81|GlobalPlatform Card Specification Amendment B – Remote Application Management over HTTP, version 1.1.3, May 2015.|
|[14]|Composite- Product- Evaluation|Joint Interpretation Library – Composite Product Evaluation for Smart Cards and similar devices, Version 1.4, August 2015.|
|[15]|SIM API|3GPP TS 43.019 - Subscriber Identity Module Application Programming; Interface (SIM API) for Java Card, version 6.0.0, release 6, December 2004.|
|[16]|UICC API|ETSI TS 102 241 - UICC Application Programming Interface (UICC API) for Java Card, version 9.2.0, release 9, March 2012.|
|[17]|(U)SIM API|3GPP TS 31.130 - (U)SIM API for Java™ Card, version 9.4.0, release 9, April 2012.|
|[18]|ISIM API|3GPP TS 31.133 - ISIM API for Java Card™, version 9.2.0 - release 9, May 2011.|
|[19]|AIS 20/31|AIS20: Functionality classes and evaluation methodology for deterministic random number generators, version 3.0, May 2013 AIS31: Functionality classes and evaluation methodology for physical random number generators, version 3.0, May 2013.|
|[20]|MILENAGE|3GPP TS 35.205, 3GPP TS 35.206, 3GPP TS 35.207, 3GPP TS 35.208, 3GPP TR 35.909 3rd Generation Partnership Project; Technical Specification Group Services and System Aspects; 3G Security; Specification of the MILENAGE Algorithm Set: An example algorithm set for the 3GPP authentication and key generation functions f1, f1*, f2, f3, f4, f5 and f5*; • Document 1: General; • Document 2: Algorithm Specification; • Document 3: Implementers Test Data; • Document 4: Design Conformance Test Data; • Document 5: Summary and results of design and evaluation.|

V2.1 Page 9 of 172

|[21]|TUAK|3GPP TS 35.231, 3GPP TS 35.232, 3GPP TS 35.233, “Specification of the TUAK algorithm set: A second example algorithm set for the 3GPP authentication and key generation functions f1, f1*, f2, f3, f4, f5 and f5*;|
|---|---|---|
|[22]|3GPP Authent|3GPP TS 33.102, 3rd Generation Partnership Project; Technical Specification Group Services and System Aspects; 3G Security; Security architecture, version 12.2.0, release 12, December 2014. 3GPP TS 33.401, 3rd Generation Partnership Project; Technical Specification Group Services and System Aspects; 3GPP System Architecture Evolution (SAE); Security architecture, version 12.16.0, release 12, December 2015.|
|[23]|SGP.21|Remote SIM Provisioning (RSP) Architecture, version: • 2.1, GSMA, February 2017. • 2.2, GSMA, September 2017. • 2.3, GSMA, June 2021. • 2.4, GSMA, August 2021. • 2.5, GSMA, November 2022. • 3.0, GSMA, March 2022. • 3.1, GSMA, December 2023|
|[24]|SGP.22|Remote SIM Provisioning (RSP) Technical Specification, version: • 2.1, GSMA, February 2017. • 2.2.x GSMA, June 2020. • 2.3, GSMA, June 2021. • 2.4, GSMA, October 2021. • 2.5, GSMA, May 2023. • 3.0, GSMA, October 2022. • 3.1, GSMA, December 2023|
|[25]|3GPP Numbering|3GPP TS 23.003 version 15.3.0 - Numbering, addressing and identification (Release 15).|
|[26]|NFC Req|GSMA TS.26 – NFC Handset Requirements, version 11.0, June 2017.|
|[27]|JIL|Security requirements for post-delivery code loading, Joint Interpretation Library, Version 1.0, February 2016|
|[28]|GP SE PP|GlobalPlatform Secure Element Protection Profile|
|[29]|SGP.24|RSP Compliance Process, version: • 2.6 GSMA, January 2025 • 3.0 GSMA, December 2023 • 3.1 GSMA, March 2024 • 3.2 GSMA, January 2025|
|[30]|eUICC Profile Package|Trusted Connectivity Alliance (formerly SIMalliance) eUICC Profile Package: Interoperable Format Technical Specification,|

- Document 1: Algorithm specification;
- Document 2: Implementers’ test data;
- Document 3: Design conformance test data.”
V2.1 Page 10 of 172

|||version 2.1 or Higher|
|---|---|---|
|[31]|SGP.29|GSMA EID Definition and Assignment Process, version • 1.0 GSMA, July 2020|
|[32]|TS.48|GSMA Generic eUICC Test Profile for Device Testing|
|[33]|ETSI TS 102 220|Smart Cards; ETSI numbering system for telecommunication application providers|
|[34]|PP0117|Secure Sub-System in System-on-Chip (3S in SoC) Protection Profile, Version: • v1.5 - BSI-CC-PP-0117-2022 • v1.8 – BSI-CC-PP-0117-v2-2023 References to [34] in this PP may be interpreted as any of the two versions of this document. References to [34] version 1.8 (BSI-CC-PP-0117-v2-2023) shall be interpreted as only the version 1.8 (BSI-CC-PP-0117-v2-2023) of the document.|
|[35]|SGP.31|eSIM IoT Architecture and Requirements, version: • 1.0, GSMA, April 2022. • 1.1, GSMA, May 2023. • 1.2 GSMA, April 2024|
|[36]|SGP.32|eSIM IoT Technical Specification, version: • 1.0, GSMA, May 2023. • 1.1 GSMA, April 2024. • 1.2 GSMA, June 2024.|
|[37]|CC1v2022|Common Criteria for Information Technology Security Evaluation, Part 1: Introduction and general model, version CC:2022 Revision 1, November 2022.|
|[38]|CC2v2022|Common Criteria for Information Technology Security Evaluation, Part 2: Security functional components, version CC:2022 Revision 1, November 2022.|
|[39]|CC3v2022|Common Criteria for Information Technology Security Evaluation, Part 3: Security assurance components, version CC:2022 Revision 1, November 2022.|
|[40]|CC5v2022|Common Criteria for Information Technology Security Evaluation, Part 5: Pre-defined packages of security requirements, version CC:2022 Revision 1, November 2022.|
|[41]|ERRATA|Errata and Interpretation for CC 2022 (Release 1) and CEM 2022 (Release 1), 2024-07-22, Version 1.1, Unique identifier 002, CCMB|

# 0.2 Definition of Terms

Besides the terms described in the next table, the terminology and abbreviations of Common Criteria apply (see [37], [38], [39] and [40]). V2.1 Page 11 of 172

|Term|Description|
|---|---|
|Additional Code|Code activated by the Atomic Activation on the Initial TOE to generate the final TOE. For instance, Additional Code could: correct flaws, add new functionalities, update the operating system (definition from [27]).|
|Alternative SM-DS|SM-DS used in cascade mode with a Root SM-DS to redirect Event Registration from an SM-DP+ to the Root SM-DS.|
|Consumer Device|As per the definition of Device in SGP.22[24].|
|Device|Consumer Device or IoT Device|
|Disabled (Profile)|The state of a Profile where all files and applications (e.g. NAA) present in the Profile are not selectable over the eUICC- Terminal interface.|
|Discrete eUICC|An eUICC implemented on discrete standalone hardware, including its own dedicated volatile and non-volatile memory. A Discrete eUICC can be removable or non-removable.|
|eIM Configuration Operation|As defined in SGP.32[36].|
|Enabled (Profile)|The state of a Profile when its files and/or applications (e.g., NAA) are selectable over the UICC-Terminal interface.|
|Enterprise|A business, organization or government entity that subscribes to mobile services to be utilized by its workforce in support of the business or activities of the Enterprise. The Enterprise as the Subscriber owns the relationship with the Mobile Service Provider(s).|
|Enterprise Capable Device|A Device that supports the installation and enforcement of Enterprise Rules.|
|Enterprise Profile|An Operational Profile for which the Subscriber is an Enterprise. This profile may include restrictions on the End User of the Device.|
|Enterprise Rule|A rule stored in an Enterprise Profile that can be used by the Profile Owner to restrict End User controllability for enabling and installing Profiles on Enterprise Capable Devices.|
|eSIM CA|As defined in SGP.21 [23] V3.0.|
|eSIM IoT Remote Manager|As defined in SGP.32 [36].|
|eUICC|A UICC which enables the remote and/or local management of Profiles in a secure way. NOTE: The term originates from “embedded UICC”.|
|eUICCInfo2|Contains the full eUICC information related to properties and capabilities of the eUICC. These information are shared with an authenticated RSP server (i.e, SM-DP+ or SM-DS).|
|eUICC Certificate|A certificate issued by the EUM for a specific eUICC. This Certificate can be verified using the EUM Certificate.|

V2.1 Page 12 of 172

|eUICC Manufacturer|Supplier of the eUICCs and resident software (e.g. firmware and operating system).|
|---|---|
|eUICC-ID|Unique identifier for the eUICC as defined in the SGP.02 [24] or alternatively with the new format as defined in SGP.29 [31] See further explanation on section 4.3.1 of SGP.22 [24]|
|eUICC OS Update|Mechanism to correct existing features on an eUICC by the original OS Manufacturer when the eUICC is in the field.|
|eUICC Package|As defined in SGP.32 [36].|
|Event|A Profile download which is set by an SM-DP+ on behalf of an Operator, to be processed by a specific eUICC.|
|EventID|Unique identifier of an Event for a specific EID generated by the SM-DP+ / SM-DS.|
|Event Record|The set of information stored on the SM-DS for a specific Event, via the Event Registration procedure. This information consists of either: • the Event-ID, EID, and SM-DP+ address or • the Event-ID, EID, and SM-DS address.|
|Event Registration|A process notifying the SM-DS on the availability of information on either a specific SM-DP+ or a specific SM-DS for a specific eUICC.|
|EUM Certificate|A certificate issued to a GSMA accredited EUM which can be used to verify eUICC Certificates. This Certificate can be verified using the Root Certificate.|
|Integrated Circuit Card ID|Unique number to identify a Profile in an eUICC. Note: the ICCID throughout this specification is used to identify the Profile.|
|Integrated eUICC|An eUICC implemented on an Integrated TRE.|
|Integrated TRE|A TRE implemented inside a System-on-Chip (SoC), optionally making use of remote volatile and/or non-volatile memory.|
|International Mobile Subscriber Identity|Unique identifier owned and issued by Mobile operators to (U)SIM applications to enable Devices to attach to a network and use services as defined in 3GPP TS 23.003 [25] section 2.2.|
|IoT Device|As defined in SGP.32 [36].|
|IoT Profile Assistant|As defined in SGP.32 [36].|
|Issuer Identifier Number|The first 8 digits of the EID.|

V2.1 Page 13 of 172

|Issuer Security Domain|A security domain on the UICC as defined by GlobalPlatform Card Specification [11].|
|---|---|
|Local Profile Assistant|A functional element in the Device or in the eUICC that provides the LPD, LDS and LUI features. When LPA is located in the Device, these elements are noted LPAd, LPDd, LUId, LDSd. When LPA is located in the eUICC, these elements are noted LPAe, LPDe, LUIe, LDSe. Where LPA, LPD, LDS or LUI are used, it applies to the element independent of its location in the Device or in the eUICC.|
|Local Profile Management|Local Profile Management are operations that are locally initiated on the End User (ESeu) interface.|
|Local Profile Management Operation|Local Profile Management Operations include enable Profile, disable Profile, delete Profile, query Profile Metadata, eUICC Memory Reset, eUICC Test Memory Reset and Set Nickname.|
|MatchingID|Equivalent to “Activation Code Token“as defined in SGP.21 [23]: “A part of the Activation Code information provided by the Operator/ Mobile Service Provider to reference a Subscription“.|
|Mobile Network Operator|An entity providing access capability and communication services to its End User through a mobile network infrastructure.|
|Mobile Network Operator Security Domain (MNO-SD)|Part of the Profile, owned by the Operator, providing the Secured Channel to the Operator’s Over The Air (OTA) Platform. It is used to manage the content of a Profile once the Profile is enabled.|
|Network Constrained Device|As defined in SGP.32 [36].|
|NFC Device|A Device compliant with GSMA TS.26 [26].|
|Notification|A report about a Profile download and Local Profile Management Operation processed by the eUICC.|
|Managing SM-DP+|An SM-DP+ that is authorised by the Profile Owner to perform RPM to the eUICC on which their Profile resides.|
|Operational Profile|A Profile that allows connectivity to a commercial mobile network.|
|OTA Keys|The credentials included in the Profile, used in conjunction with OTA Platforms.|
|OTA Platform|An Operator platform for remote management of UICCs and the content of Enabled Operator Profiles on eUICCs.|
|Platform Management|A set of functions related to the, enabling, disabling and deletion of a Profile and/or the transport of Profile Management functions to an eUICC. Platform Management does not affect the contents of a Profile.|
|Profile|Combination of a file structure, data and applications to be provisioned onto, or present on, an eUICC and which typically allows, when enabled, the access to a specific network A Profile can be an Operational, Provisioning or Test Profile.|

V2.1 Page 14 of 172

|Profile Component|A Profile Component is an element of the Profile, when installed in the eUICC, and MAY be one of the following: • An element of the file system like an MF, EF or DF; • An Application, including NAA and Security Domain; • Profile metadata, including Profile Policy Rules; • An MNO-SD.|
|---|---|
|Profile Management|A set of functions related to the downloading, installation and content update of a Profile in a dedicated ISD-P on the eUICC. Download and installation are protected by Profile Management Credentials shared between the SM-DP+ and the ISD-P.|
|Profile Management Credentials|Data required within an eUICC so that a Profile downloaded from an external entity can be decrypted and installed on the eUICC.|
|Profile Management Operation|Local or Remote Profile Management operation: Enable Profile, Disable Profile, Delete Profile|
|Profile Nickname|Alternative name of the Profile set by the End User.|
|Profile Policy Authorisation Rule|A set of data that governs the ability of a Profile Owner to make use of a Profile Policy Rule in a Profile.|
|Profile Policy Rule|Defines a qualification for or enforcement of an action to be performed on a Profile when a certain condition occurs.|
|Profile State Management Operation|As defined in SGP.32[36].|
|Profile Type|Operator specific defined type of Profile. This is equivalent to the “Profile Description ID“as described in Annex B of SGP.21 [23]|
|Provisioning Profile|A Profile that allows connectivity to a commercial mobile network solely to provide system services, such as the provisioning of Profiles.|
|Reference Enterprise Rule|The Enterprise Rule that is currently being enforced by the eUICC.|
|Remote Profile Management|Profile Management operations performed by a Managing SM- DP+ at the request of the Profile Owner.|
|Roles|Roles are representing a logical grouping of functions.|
|Root SM-DS|A globally identified central access point for finding Events from one or more SM-DP+(s).|
|Rules Authorisation Table|A set of Profile Policy Authorisation Rules that, together, determines the ability of a Profile Owner to make use of a set of Profile Policy Rules in a Profile.|
|SCP-SGP22|Protocol for Profile Protection and eUICC Binding defined in [24] and based on SCP11 ([11] Amendment F)|
|Mobile Service Provider|As defined in SGP.21[23]|

V2.1 Page 15 of 172

|SM-DP+ OID|Identifier of the SM-DP+ that is globally unique and is included as part of the SM-DP+ Certificate.|
|---|---|
|SM-DS OID|Identifier of the SM-DS that is globally unique and is included as part of the SM-DS Certificate.|
|Subscription|Describes the commercial relationship between the End User and the Mobile Service Provider.|
|Subscription Manager Data Preparation+ (SM-DP+)|This role prepares Profile Packages, secures them with a Profile protection key, stores Profile protection keys in a secure manner and the Protected Profile Packages in a Profile Package repository, and allocates the Protected Profile Packages to specified EIDs. The SM-DP+ binds Protected Profile Packages to the respective EID and securely downloads these Bound Profile Packages to the LPA of the respective eUICC. The SM-DP+ also performs Remote Profile Management.|
|Subscription Manager Discovery Server (SM-DS)|This is responsible for providing addresses of one or more SM- DP+(s) to a LDS.|
|Tamper Resistant Element|A security module consisting of hardware and low-level software providing resistance against software and hardware attacks, capable of securely hosting operating systems together with applications and their confidential and cryptographic data.|
|Test Profile|As defined in SGP.22 [24].|
|UI Constrained Device|As defined in SGP.32[36].|
|User Intent|As defined in SGP.22 [24].|

# 0.3 Abbreviations

Besides the terms described in the next table, the terminology and abbreviations of Common <u>Criteria apply (see [37], [38], [39] and [40]).</u>

|Abbreviation|Description|
|---|---|
|AID|Application Identifier|
|ASN.1|Abstract Syntax Notation One|
|CERT.CI.ECDSA|Certificate of the eSIM CA for its Public ECDSA Key|
|CERT.DPauth.ECDSA|Certificate of the SM-DP+ for its Public ECDSA key used for SM-DP+ authentication|
|CERT.DPpb.ECDSA|Certificate of the SM-DP+ for its Public ECDSA key used for Profile Package Binding|
|CERT.DSauth.ECDSA|Certificate of the SM-DS for its Public ECDSA key used for SM-DS authentication|
|CERT.EUICC.ECDSA|Certificate of the eUICC for its Public ECDSA key|
|CERT.EUM.ECDSA|Certificate of the EUM for its Public ECDSA key|

V2.1 Page 16 of 172

|CERT.DP.TLS|Certificate of the SM-DP+ for securing TLS connections (version >= 1.2)|
|---|---|
|CERT.DS.TLS|Certificate of the SM-DS for securing TLS connections (version >= 1.2)|
|CERT.EIM.ECDSA|Certificate of the eIM for signing eUICC Packages.|
|CERT.EIM.TLS|Certificate of the eIM for securing TLS/DTLS connections (version >= 1.2)|
|CMAC|Cipher-based MAC|
|CRL|Certificate Revocation List|
|DH|Diffie-Hellman|
|ECASD|eUICC Controlling Authority Security Domain|
|ECC|Elliptic Curve Cryptography|
|ECDSA|Elliptic Curve cryptography Digital Signature Algorithm|
|ECKA|Elliptic Curve cryptography Key Agreement algorithm|
|eCO|eIM Configuration Operation|
|EID|eUICC-ID|
|eIM|eSIM IoT Remote Manager|
|ETSI|European Telecommunications Standards Institute|
|EUM|eUICC Manufacturer|
|GP|GlobalPlatform|
|GSMA|GSM Association|
|HLR|Home Location Register|
|ICCID|Integrated Circuit Card ID|
|IMEI|International Mobile Equipment Identity|
|IMSI|International Mobile Subscriber Identity|
|IPA|IoT Profile Assistant|
|IPAd|IoT Profile Assistant in the IoT Device|
|IPAe|IoT Profile Assistant in the eUICC|
|ISD|Issuer Security Domain|
|ISD-P|Issuer Security Domain Profile|
|ISD-R|Issuer Security Domain Root|
|ISO|International Standards Organisation|
|ITU|International Telecommunications Union|
|LDS|Local Discovery Service|
|LDSd|Local Discovery Service when LPA is in the Consumer Device|
|LDSe|Local Discovery Service when LPA is in the eUICC|
|LPA|Local Profile Assistant|
|LPAd|Local Profile Assistant when LPA is in the Consumer Device|
|LPAe|Local Profile Assistant when LPA is in the eUICC|
|LPD|Local Profile Download|

V2.1 Page 17 of 172

|LPDd|Local Profile Download when LPA is in the Consumer Device|
|---|---|
|LPDe|Local Profile Download when LPA is in the eUICC|
|LTE|Long Term Evolution|
|LUI|Local User Interface|
|LUId|Local User Interface when LPA is in the Consumer Device|
|LUIe|Local User Interface when LPA is in the eUICC|
|MAC|Message Authentication Code|
|MEP|Multiple Enabled Profiles|
|MNO|Mobile Network Operator|
|NAA|Network Access Application|
|PSMO|Profile State Management Operation|
|NCD|Network Constrained Device|
|OTA|Over The Air|
|otPK.DP.ECKA|One-time Public Key of the SM-DP+ for ECKA|
|otPK.DP.KAeac|One-time Public Key of the SM-DP+ for ECKA for Device Change (optional)|
|otPK.EUICC.ECKA|One-time Public Key of the eUICC for ECKA|
|otSK.DP.ECKA|One-time Private Key of the SM-DP+ for ECKA|
|otSK.EUICC.ECKA|One-time Private Key of the eUICC for ECKA|
|otSK.EUICC.ECKAeac|One-time Private Key of the eUICC for ECKA for Device Change (optional)|
|PE|Profile Element|
|PKI|Public Key Infrastructure|
|D.PK.CI.ECDSA|Public Key of the eSIM CA, part of the CERT.CI.ECDSA|
|PK.DPauth.ECDSA|Public Key of the SM-DP+ part of the CERT.DPauth.ECDSA|
|PK.DPpb.ECDSA|Public Key of the SM-DP+ part of the CERT.DPpb.ECDSA|
|PK.DSauth.ECDSA|Public Key of the SM-DS part of the CERT.DSauth.ECDSA|
|PK.EIM.ECDSA|Public Key of the eIM, optionally part of the CERT.EIM.ECDSA|
|PK.EUICC.ECDSA|Public Key of the eUICC, part of the CERT.EUICC.ECDSA|
|PK.EUM.ECDSA|Public Key of the EUM, part of the CERT.EUM.ECDSA|
|POS|Point Of Sale|
|PPI|Profile Package Interpreter|
|PPE|Profile Policy Enabler|
|PRE|Profile Rules Enforcer|
|PPR|Profile Policy Rule|
|RAT|Rules Authorisation Table|
|RPM|Remote Profile Management|
|RSP|Remote SIM Provisioning|
|SAS|Security Accreditation Scheme|
|SCP|Secure Channel Protocol|
|SD|Security Domain|

V2.1 Page 18 of 172

|S-ENC|Session key for message encryption/decryption|
|---|---|
|SEP|Single Enabled Profile|
|S-MAC|Session Key for message MAC generation/verification|
|SoC|System on Chip|
|ShS|Shared Secret|
|SK.CI.ECDSA|Private key of the eSIM CA for signing certificates|
|SK.DPauth.ECDSA|Private Key of the of SM-DP+ for creating signatures for SM-DP+ authentication|
|SK.DPpb.ECDSA|Private key of the SM-DP+ used to provide signatures for Profile binding|
|SK.DSauth.ECDSA|Private Key of the of SM-DS for creating signatures for SM-DS authentication|
|SK.EUICC.ECDSA|Private key of the eUICC for creating signatures|
|SK.EUM.ECDSA|Private key of the EUM for creating signatures|
|SK.DP.TLS|Private key of the SM-DP+ for securing TLS connection connections (version >= 1.2)|
|SK.DS.TLS|Private key of the SM-DS for securing TLS connection connections (version >= 1.2)|
|SM-DP+|Subscription Manager Data Preparation (Enhanced compared to the SM-DP in SGP.02 [3])|
|SM-DS|Subscription Manager Discovery Server|
|SVN|SGP.22 Specification Version Number (referred to as 'eSVN' in SGP.21 [23]).|
|TLS|Transport Layer Security (version >= 1.2)|
|TRE|Tamper Resistant Element|
|UICD|UI Constrained Device|
|USIM|Universal Subscriber Identity Module|
|3S|Secure Sub-System|

# 1 Introduction

This document defines a Protection Profile (PP) for the remote provisioning and management of the eUICC in Consumer and IoT Devices, following the modular approach from [37], and consisting of:

|-|Base-PP (described in sections 1 to 6),|
|---|---|
|-|LPAe PP-Module (described in section 7),|
|-|LPAe PP-Configuration (defined in section 8),|
|-|IPAe PP-Module (defined in section 9) and|
|-|IPAe PP-Configuration(defined in section 10).|
|-|Dual LPAe and IPAe PP-configuration (defined in section 11).|

## 1.1 Protection Profile identification

**Title**: eUICC for Consumer and IoT Devices Protection Profile **Author**: GSMA V2.1 Page 19 of 172

**Editor**: GSMA **Reference:** SGP.25.Base **Version**: 2.1 **CC Version**: CC:2022 release 1 **Assurance Level**: EAL4 augmented with ALC_DVS.2 and AVA_VAN.5 **General Status**: Complete **Keywords**: eUICC, Consumer Devices, IoT Devices, Remote SIM provisioning

*Application Note 0:* If the optional security assurance component ALC_FLR.2 is added it needs to be added in the line “Assurance Level”.

## 1.2 TOE overview

This section presents the architecture and common usages of the Target of Evaluation (TOE). The TOE of this Protection Profile is the embedded UICC software that implements:

- GSMA RSP Architecture Specification [23] and Technical Specification [24] for Consumer Devices and/or
- GSMA eSIM IoT Architecture and Requirements [35] and eSIM IoT Technical Specification [36] for IoT Devices.
The eUICC provides protection of its functionality and assets against on-card applications and off-card actor The ST writer SHALL indicate which versions of the specifications are implemented by the TOE. This TOE is loaded on a secure IC or a secure subsytem integrated in a SoC. The secure IC itself can be embedded or integrated onto a Device, but it can also be removable (for more details on the scope of the TOE, see Figure 1). The TOE includes:

- The Application Layer: privileged applications, such as Security Domains, providing the remote provisioning and administration functionality (the notion of Security Domain follows the definition given by [11]): o An ISD-R, including LPA/IPA Services, providing life-cycle management of
profiles; o An ECASD providing secure storage of credentials and security functions for key establishment and eUICC authentication; o ISD-P security domains, each one hosting a unique profile.

- The Platform Layer: a set of functions providing support to the Application Layer: o A Telecom Framework providing network authentication algorithms; o A Profile Package Interpreter translating Profile Package data into an installed
Profile; o And a Profile Rules Enforcer which comprises the Profile Policy Enabler (Profile Policy verification and enforcement functions) and the enforcement of Enterprise Rules. The secure IC and its embedded software are considered as the environment of the eUICC, covered by security objectives. Nevertheless, any eUICC evaluation against this PP shall comprehend the whole including:

- The complete TOE of the PP;
V2.1 Page 20 of 172

- The secure IC platform and OS;
- The Runtime Environment (for example Java Card System).
Remark: If the TOE provides eUICC OS Update functionality then the use of eUICC OS Update PP-Module is mandatory. The ST author should provide their own rationale for meeting the defined security objectives (See Appendix A).

### 1.2.1 TOE type

The TOE type is software. The eUICC is a component in a Device. The eUICC is connected to a given mobile network, by the means of its currently enabled MNO Profile.

The Security Target of the TOE shall include the whole eUICC – however this Protection Profile only includes the bricks showed (in blue) on the figure hereafter.

The Runtime Environment (RE) is not part of the TOE. However the TOE requires that the underlying RE meets a series of security objectives (see objectives OE.RE.* in section 4.2.2) that are met by the Java Card System Protection Profile [1]. The figure hereafter takes such a Java Card System as an example of RE.

The Profiles are not part of the TOE.

**Figure 1 Scope of the TOE based on [PP0084]**

V2.1 Page 21 of 172

**Figure 2 Scope of the TOE based on [PP0117]**

#### 1.2.1.1 Application Layer

The goal of the Application layer is to implement the eUICC functionalities described in [23] and [24], which rely on the notion of a Profile. A Profile is the combination of a file structure, data and applications to be provisioned onto, or present on, an eUICC. Each Profile, combined with the functionality of the eUICC, behaves basically as a SIM card. An eUICC may contain more than one Profile. If an eUICC supports SEP (Single Enabled Profile), then only one Profile can be activated at a time. If an eUICC supports MEP (Multiple Enabled Profiles), then more than one profile can be activated at a time. Each Profile is controlled by a unique ISD-P. A Profile can have several forms:

- A Provisioning Profile: A Profile that allows connectivity to a mobile network solely to provide the provisioning of Profiles;
- An Operational Profile: A Profile that allows connectivity to a mobile network;
- A Test Profile: A Profile that can only be used in Device Test Mode and cannot be used to connect to any MNO. The support of this kind of profile is not mandatory for an eUICC implementation.
NOTE: The GSMA Generic Test Profile [32] is an example of a Test Profile that supports a wide range of development, certification, and repair/refurbishment testing activities. This document will use the term “Profile” to describe either Provisioning Profiles, Operational Profiles, or Test Profiles. All Profiles include Network Access Applications and associated Parameters, but these applications rely on the algorithms stored in the platform layer of the eUICC. In the same manner, the Profile includes policy rules (PPR) and may include Enterprise Rules, but relies on the Platform Layer to have them enforced on the eUICC. The Profile structure, composed of a set of Profile Components, is specified by, and under the full control of, the MNO. The full Profile structure shall be contained in a unique ISD-P. The Profile structure shall contain a Profile Component, called MNO-SD, which performs an identical Role as the ISD for a UICC. The Profile structure shall include:

- The MNO-SD;
- Supplementary Security Domains (SSD) and a CASD;
V2.1 Page 22 of 172

- Applets;
- Applications, e.g. NFC applications;
- NAAs;
- Other elements of the File System;
- Profile metadata, including Profile Policy Rules (PPR) and optionally, Enterprise Rules.
More details on the Profile can be found in [23] and [24]. In addition to Profile data, the eUICC itself has a Rules Authorisation Table (RAT) that is used by the Profile Policy Enabler (PPE) and the Local Profile Assistant (non-TOE element LPAd) to determine whether or not a Profile containing PPRs is authorised and can be installed on the eUICC. The RAT is initialised at eUICC manufacturing time, or during the initial Device setup provided that there is no installed Operational Profile. In particular, it cannot be affected by the Memory Reset function.

### <u>ISD-P</u>

The ISD-P is a secure container (Security Domain) for the hosting of a Profile. The ISD-P is also used for updating the Profile Metadata on behalf of the MNO. As defined in [24], the ISD-P shall ensure that:

a) It hosts a unique Profile;
b) Only the following Application Layer components shall have access to the profiles:
- ISD-P;
- ISD-R, which shall only have access to the metadata of the profiles;
c) A Profile component shall not have any visibility of, or access to, components outside its ISD-P. An ISD-P shall not have any visibility of, or access to, any other ISD-P;
d) Deletion of a Profile shall remove the containing ISD-P and all Profile components of the Profile.
### <u>ISD-R</u>

The ISD-R is responsible for the creation of new ISD-Ps and life-cycle management of all ISD- Ps. An ISD-R shall be created within an eUICC at the time of manufacture. The ISD-R is used for the Profile download and installation, in collaboration with the Profile Package Interpreter for the decoding/interpretation of the received Profile Package, and with an ISD-P as a target. As defined in [24]:

a) There shall be only one ISD-R on an eUICC;
b) The ISD-R shall be installed and personalized by the EUM during eUICC manufacturing. The ISD-R shall be associated with itself;
c) The ISD-R cannot be deleted or disabled.
*LPA/IPA Services* The LPA/IPA Services is the subset of ISD-R functionalities that provide the necessary access to the services and data required by LPA (the non-TOE element LPAd or the LPAe PP-Module- TOE-element LPAe) or IPA (the non-TOE element IPAd or the IPAe PP-Module- TOE-element IPAe). These services are:

- Transfer Bound Profile Package from the LPAd to the ISD-P;
V2.1 Page 23 of 172

- Provide list of installed Profiles;
- Retrieve EID;
- Provide Local/Remote Profile Management Operations (SGP.22);
- Transfer eUICC Package from the IPAd to the ISD-R (SGP.32).
LPA Services are mandatory even if the LPAe is provided in the eUICC. LPA/IPA Services code is located in the ISD-R.

### <u>MNO-SD</u>

The MNO-SD is the on-card representative of the MNO Platform. It contains the MNO Over- The-Air (OTA) keys and provides a secure OTA channel.

### <u>ECASD</u>

The Embedded UICC Controlling Authority Security Domain (ECASD) is responsible for the secure storage of credentials used to enforce trust in the identities of Actors (eUICC, remote Actors such as SM-DS or SM-DP+) and provides security functions used during key establishment and eUICC authentication. As defined in [23], the ECASD has the following properties:

a) There can only be one ECASD on an eUICC;
b) It is installed and personalised by the EUM during the eUICC manufacturing as described in [11];
c) It has eUICC private key(s) for creating signatures;
d) It has associated certificate(s) for eUICC authentication;
e) It has the eSIM CA public key(s) for verifying SM-DP+ and SM-DS certificates;
f) It has the certificate of the EUM;
g) It MAY have the eIM public key(s) or certificate(s) for verifying eIM messages (SGP.32).
#### 1.2.1.2 Platform layer

This PP does not assume that the Platform code is realized by applications, native applications/libraries or OS services, that is, the Platform layer is *not* meant to relate to “platform” as a pseudonym for a runtime environment (e.g. Java Card). The Platform capabilities include:

- The Telecom Framework, which includes algorithms used by Network Access Applications (NAA) to access mobile networks. The NAAs are part of the Profiles, but the algorithms, as part of the Telecom Framework, are provisioned onto the eUICC during manufacturing.
- The Profile Package Interpreter, an eUICC Operating System service that translates the Profile Package data as defined in eUICC Profile Package Specification [30] into an installed Profile using the specific internal format of the target eUICC.
- The Profile Rules Enforcer, which implements the enforcement of Enterprise Rules, and the Profile Policy Enabler (PPE). The PPE has two functions: o Verification that a Profile containing PPRs is authorised by the RAT; o Enforcement of the PPRs of a Profile.
A developer may choose, if at all possible, to implement some of Profile management functions V2.1 Page 24 of 172

in the SDs, for example the policy enforcement may be realized completely by the ISD-R. The Profile Package Interpreter and Profile Rules Enforcer are only defined here to identify the platform code supporting the SDs *if it exists*. *Application Note 1:* Authentication to a Public Mobile Network (PMN) is done in accordance with the 3GPP standards [22]. According to these standards (especially TS 33.102 [22]) the 3G and 4G authentication mechanisms allow the response values RES to have a length that is any multiple of 8 bits between 32 and 128 bits inclusive. In practice, either 32-bit or 64-bit RES is used. This Protection Profile covers products only when used to create 64-bit RES. Operators choosing to use 32-bit RES will therefore be using the product outside the scope of this Protection Profile. The Protection Profile includes origin authentication of the PMN that owns the customer subscription to the Profile. It includes also entity authentication of the Profile to the PMN in which a customer subscriber is roaming on. It does not include entity authentication of this visited PMN to the Profile, except in 4G authentication. The RE code is out of scope of this Protection Profile.

### 1.2.2 TOE usage

The eUICC will contain several MNO Profiles, each of them being associated with a given International Mobile Subscriber Identity (IMSI). The primary function of the Profile is to authenticate the validity of a Device when accessing the network. The Profile is MNO’s property, and stores MNO specific information. An eUICC with an enabled operational Profile provides the same functionality as a SIM or USIM card.

### 1.2.3 TOE life-cycle

The TOE life-cycles depends on the type of the hardware platform that could be either a secure IC or a secure subsytem integrated in a SoC.

#### 1.2.3.1 Life-cycle compared to a secure IC Platform life-cycle

The TOE life-cycle is different from a traditional smartcard life-cycle, due to the post- issuance provisioning functionality.

The figures hereafter show the description of the TOE life-cycle, compared to the [2] life- cycle. The delivery of the TOE may be performed at different stages.

V2.1 Page 25 of 172

**Figure 3 TOE life-cycle – TOE delivery compared to the [PP0084]**

The reader may refer to [2] for a thorough description of Phases 1 to 7: -Phases 1 and 2 compose the product development: Embedded Software (IC Dedicated Software, OS, RE, applications, other Platform components such as PPI, PRE, Applications) and IC development; -Phase 3 and 4 correspond to IC manufacturing and packaging, respectively. Some IC pre-personalisation steps may occur in Phase 3; -Phase 5 concerns the embedding of software components within the IC; -Phase 6 is dedicated to the product personalisation prior final use; -Phase 7 is the product operational phase.

The eUICC life-cycle is composed of the following stages:

- **Phase a :** eUICC Platform Development corresponds to the first two stages of the IC development;
- **Phase b :** Storage, pre-personalisation and test cover the stages related to manufacturing and packaging of the IC;
- *TOE Delivery [optional]: At this phase the delivery of the could happen, if the TOE is* *already self-protected;*
- **Phase c :** eUICC platform storage, pre-personalization, test covers the stage of the embedding of software products onto the eUICC;
- *TOE Delivery [optional]: At this phase the delivery of the TOE could happen, if the* *TOE is already self-protected except in case the Phase c and Phase d (GSMA SAS)* *are performed at the same secure site in which case the eUICC Manufacturer is* *considered as trusted administrator to enable the TOE self-protection before the end* *of phase d;*
- **Phase d :** eUICC personalization covers the ECASD /ISD-R keys and optionally
V2.1 Page 26 of 172

the addition of provisioning Profiles and Operational Profiles onto the eUICC;

- *TOE Delivery [optional]: At this phase the delivery of the TOE to the customer of the* *eUICC manufacturer happens at the latest;*
- **Phase e :** operational usage of the TOE covers the following steps: o eUICC integration onto the Device is performed by the Device
Manufacturer. The Device Manufacturer and/or the eUICC Manufacturer also register the eUICC in a given SM-DS; o The eUICC is then used to provide connectivity to the Device end-user. The eUICC may be provisioned again, at post-issuance, using the remote provisioning infrastructure.

### Application Note 2:

The ST writer must describe which delivery activities are required in their own life-cycle model and at which phase the delivery of the self-protected TOE happens.

#### 1.2.3.2 Lifecycle compared to a 3S Platform lifecycle

**Figure 4 TOE lifecycle – TOE delivery compared to the [PP0117]**

*Application Note 3:* For simplicity reasons, the right side of the Figure 4 does not include the eUICC implementation based on PL macro.

#### 1.2.3.3 Actors of the TOE

The eUICC delivered to the end-user can be either embedded onto the Device or removable. In addition, the end-user can have a direct interface to the eUICC.

The MNO-SD not being part of the TOE, this PP also considers that the MNO is not an Actor of the TOE.

The only Actors having an interface to the TOE are: -The Device Manufacturer, when integrating the eUICC onto the Device; -The remote provisioning Actors, during the final usage of the eUICC; V2.1 Page 27 of 172

|1.2.4 1.2.4.1|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile-eUICC); - interface to the eUICC in the case when this later is removable. - interfaces for updating the 3S FW / SW and Composite Software. Non-TOE HW/SW/FW Available to the TOE TOE interfaces|Non-confidential The application developers, during the final usage of the eUICC (since their applications, within the Profiles, will have interfaces with the applications of the And, the End User, through the Local User Interface, but possibly also via the direct 3S FW / SW developer, 3S integrator or SoC manufacturer on its behalf, will have|
|---|---|---|
|V2.1||Figure 5 TOE interfaces based on [PP0084] Page 28 of 172|

**Figure 6 TOE interfaces based on [PP0117]**

The TOE of this Protection Profile is a part of the complete eUICC. The TOE of the Security Target will include the complete eUICC except:

- The loaded Profiles consisting in a MNO-SD and associated applications;
- Any other non-TOE software, such as applications loaded on the eUICC and not belonging to a profile.
*Application Note 4:* The ST writer may choose to include these items in the ST TOE but it is not mandatory. As shown on Figure 5 and Figure 6, the ST TOE has the following interfaces:

- With the provisioning infrastructure, consisting in SM-DS, SM-DP+, eIM (SGP.32), and LPAd/IPAd interfaces (identified respectively ES11, ES8+/ES9+, ESep (SGP.32), and ES10a-c), as well as the End User interface (ESeu (SGP.22));
- With the MNO-SD: o The interface 1 (identified ES6) is used to enforce the trusted channel
between the MNO-SD and the MNO OTA Platform; o The interface 2 (internal) is used to enforce the trusted channel between the MNO- SD and the ISD-P. As the MNO-SD is not part of the TOE, a part of the enforcement of these trusted channels is ensured by the operational environment of the TOE. All communications are supported by the Platform functions, which provide a secure APDU dispatching and support for secure communications between SDs. The RE also supports communications by providing applications with means to protect the confidentiality and integrity of their communications (see OE.RE.SECURE-COMM) The RE itself relies on the secure IC and its embedded software.

V2.1 Page 29 of 172

#### 1.2.4.2 Description of Non-TOE HW/FW/SW and systems

### <u>Integrated Circuit (IC) or Chip</u>

The TOE is based on a secure IC which is a hardware Device composed of a processing unit, memories, security components and I/O interfaces. It has to implement security features able to ensure:

- The confidentiality and the integrity of information processed and flowing through the Device;
- The resistance of the secure IC to externals attacks such as physical tampering, environmental stress or any other attacks that could compromise the sensitive assets stored or flowing through it.
The IC security features are required to be certified according to [2] or [34].

### <u>LPAd/IPAd</u>

The TOE for Consumer eUICC relies on a Local Profile Assistant (LPA) or IoT Profile Assistant (IPA) component [24] and [36]. It can either be implemented at the application level as LPAe/IPAe (the case covered by the LPAe/IPAe PP-Module), or it can be implemented as a non-TOE on-device unit called LPAd/IPAd. Although LPAd/IPAd is a non-TOE component it uses the LPA/IPAd Services already mentioned in section 1.2.1.1.

### <u>Embedded software (ES)</u>

The TOE relies on an Embedded Software (ES) loaded into the secure IC and which manages the features and resources provided by the chip. It is, generally divided into two levels:

1) Low level:
- Drivers related to the I/O, RAM, ROM, EEPROM, Flash memory if any, and any other hardware component present on the secure IC;
2) High Level:
- Protocols and handlers to manage I/O;
- Memory and file manager;
- Cryptographic services and any other high level services provided by the
OS. The ES is expected to provide the following security features:

- Crypto: provides secure low-level cryptographic processing;
- Layer separation: enforces that access to low-level functionality is done only via APIs (incl. integrity/confidentiality of private data/code);
- TOE protection: does not allow any native code or application to be bypassed or altered;
- Secure operation: supports the needs for any modification to a single persistent object or class field to be atomic and provides low level transaction concurrency control;
- Memory management: provides o storage in persistent or volatile memory, depending on the needs, o low-level control accesses (segmentation fault detection),
V2.1 Page 30 of 172

o a means to perform memory operations atomically.

### <u>Runtime Environment</u>

Following [11], the Runtime Environment is responsible for: -Providing an interface to all Applications that ensures that the Runtime Environment security mechanisms cannot be bypassed, deactivated, corrupted or otherwise circumvented; -Performing secure memory management to ensure that: o Each Application's code and data (including transient session data) as well as the Runtime Environment itself and its data (including transient session data) is protected from unauthorized access from within the card. The Runtime Environment provides isolation between Security Domains via an Application Firewall; o When more than one logical channel is supported, each concurrently selected Application's code and data (including transient session data) as well as the Runtime Environment itself and its data (including transient session data) is protected from unauthorized access from within the card; The previous contents of the memory is not accessible when that memory is reused; o The memory recovery process is secure and consistent in case of a loss of power or withdrawal of the card from the card reader while an operation is in progress; -Providing communication services with off-card entities that ensures the proper transmission (according to the specific communication protocol rules) of unaltered command and response messages. The Runtime Environment also provides applications with cryptographic means to protect their communications. A Java Card System compliant to [1] typically meets these objectives, while compliance to [1] is not required by this PP. This PP uses the Java Card System as a reference for the expected Runtime Environment. Consequently, the SFRs of this PP: -Use the notion of AID*,* as described in [1], as an identification for applications for the Runtime Environment as well as the TOE; -Refer to some SFRs of the Protection Profile [1]. *Application Note 5 :* If the ST writer uses a different Runtime Environment, corresponding SFRs must be adapted to describe equivalent mechanisms.

### <u>Device</u>

The eUICC is intended to be used in a Consumer or IoT Device. The Consumer Device is expected to include a user interface, at least related to the eUICC functionality. In this case, the eUICC includes the Local User Interface (LUI) part of the LPA.

The IoT Device can be either a Network Constrained Device or a User Interface Constrained Device.

No security certification is expected to be performed on the Device itself, and the eUICC does not rely on the Device security to protect its assets.

V2.1 Page 31 of 172

### <u>MNO-SD and applications</u>

The Profile controlled by each ISD-P consists in a MNO-SD security domain, which itself may manage several applications, in the same meaning as intended by [4].

*Basic applications* Basic applications stand for applications that do not require any particular security for their own. Basic applications must be compliant with the security rules as defined in [5].

### Secure Applications

Secure applications are applications requiring a high level of security for their own assets. It is indeed necessary to protect application assets in confidentiality, integrity or availability at different security levels depending on the AP Security Policy. As such, secure applications follow a Common Criteria evaluation and certification in composition with the previously certified underlying Platform.

### <u>Remote provisioning infrastructure for Consumer Devices</u>

The eUICC interfaces with the following remote provisioning entities that are responsible for the management of Profiles on the eUICC. Figure 7 describes the communication channels of the architecture when the LPA is located in the Consumer Device (LPAd).

ES2+ **Operator** **SM-DP+**

ES12 ESent ES9+ ESop **SM-DS** ES15 ES6 ES8+ **Device** ESci ES11 **LPAd**

|||LDSd|LPDd|LUId|ESeu|||
|---|---|---|---|---|---|---|---|
|CI||LDSd ES10a|ES10b|ES10c||User||
|ESci||||||||

ESeum **eUICC** **EUM**

V2.1 Page 32 of 172

**Figure 7 Remote SIM Provisioning System, LPA in the Device**

The TOE communicates with remote servers of:

- SM-DP+, which provides Platform and Profile management commands as well as Profiles.
The TOE shall require the use of secure channels for these interfaces. The keys and certificates required for these operations on the TOE are exchanged/generated during operational use of the TOE. Identities (in terms of certificates) rely on a single root of trust called the eSIM CA, whose public key is stored pre-issuance on the eUICC. The remote servers and, if any, the security component (such as an HSM) from which the keys are obtained are referred as Trusted IT products.

### <u>Remote provisioning infrastructure for IoT Devices</u>

The eUICC interfaces with the following remote provisioning entities that are responsible for the management of Profiles on the eUICC. Figure 8 describes the communication channels of the architecture when the IPA is located in the IoT Device (IPAd).

V2.1 Page 33 of 172

**Figure 8 Remote SIM Provisioning System, IPA in the IoT Device**

The TOE communicates with remote servers of:

- SM-DP+, which provides Platform and Profile State Management commands as well as Profiles.
- eIM which provides Profile State Management Operations and eIM Configuration Operations.
The TOE shall require the use of secure channels for these interfaces. The keys and certificates required for these operations on the TOE are exchanged/generated during operational use of the TOE. Identities (in terms of certificates) rely on a single root of trust called the CA, whose public key is stored pre-issuance on the eUICC. The remote servers and, if any, the security components (such as an HSM) from which the keys are obtained are referred as Trusted IT products.

### <u>Remote provisioning infrastructure for dual Consumer and IoT Devices</u>

The eUICC is capable of interfacing with both provisioning entities indicated above (Remote provisioning infrastructure for Consumer Devices and Remote provisioning infrastructure for IoT Devices) that are responsible for the management of Profiles on the eUICC. Therefore, all communication with remote servers, key handling, secure channels and V2.1 Page 34 of 172

security components must be done according to the details above for each configuration.

### 1.2.5 Protection Profile Usage

The TOE of a Security Target conformant with this PP is the whole eUICC made of the IC, OS, RE and the TOE of this PP. The objectives for the environment (that is for the IC, OS and RE) specified in this PP shall become objectives for the TOE in the Security Target. These objectives shall be (1) either fulfilled by a previous certificate or (2) translated into SFRs by the ST author, or (3) a combination of both. Taking the example where the RE is implemented by a Java Card System:

- The first scenario corresponds to a composite evaluation in the sense of [14], with the IC, OS and JCS already certified, and the eUICC certified on top of them. The Security Target shall refer to the IC, OS and JCS Security Target(s) to fulfil the corresponding security objectives;
- The second scenario corresponds to a unified evaluation of the whole product. The ST shall define SFRs for the IC, OS and JCS in addition to those specified in this PP;
- The third scenario arises for instance when the eUICC is embedded in a certified IC, but the OS and JCS features have not been certified. Therefore, the ST shall refer to the IC Security Target to fulfil the IC objectives and shall introduce SFRs in order to meet the objectives for the OS and JCS. This is a composite evaluation of the system composed of the eUICC software, JCS and OS on top of a certified IC.
The ST author is allowed to add objectives for the TOE regarding other aspects than those specified in this Protection Profile provided the CC conformance rules are met. This may arise, for instance, if the product is intended to include MNO Profiles that must fulfil [4]. In particular, in a composite evaluation [14], a composite product Security Target (typically for a TOE composed of the eUICC with secure applications) will have to comply with several application security requirements:

- Where there is no application Protection Profile, the composite product Security Target describes the security requirements of the secure application embedded into the previously certified TOE;
- When an application Protection Profile has already been certified, the security requirements of this PP are described within the new composite product Security Target.
A secure application embedded into the eUICC can be certified in composition [14] at a maximum assurance level of EAL4+, which is the EAL of this PP. For specific needs, some security functions of the secure application may envisage to pursue a higher security assurance level (typically using formal methods) for the secure application only and outside composition activities. The additional elements of evidence on the secure application reinforce the trust on the security level of the application.

## 1.3 High-level view of threats

This section aims to provide contextual information regarding the threats considered in this Protection Profile correspond to the high-level scenarios described hereafter.

V2.1 Page 35 of 172

|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile “First-level” threats|Non-confidential|
|---|---|
|V2.1|Figure 9 “First-level” threats (1) Page 36 of 172|

**Figure 10 “First-level” threats (2)**

### Unauthorized Profile / Platform management

An off-card Actor or on-card application may try to compromise the eUICC in two different ways, by trying to perform:

- Unauthorized Profile management (typically altering Profile data before or after installation);
- Unauthorized Platform management (typically trying to disable an enabled Profile);
This Protection Profile covers these threats by defining Security Domains: data and capabilities associated to a Security Domain are accessible only to its legitimate owner. The Security Domains are supported by the platform functions. Their isolation is also supported by the Application Firewall provided by the Runtime Environment of the TOE.

The security domain related to the Profile management is the ISD-P, while the security domain in charge of Platform management is the ISD-R.

### Identity tampering

An attacker may try to bypass the protections against the two categories of threats defined above. A possible vector would consist in directly modifying the identity of the eUICC, or identities of actors via an on-card application. This may be performed, for example, by modifying secrets generated for session establishment, or modifying the eSIM CA public key. The security objectives covering this threat consist in defining a dedicated Security Domain (ECASD). Identity data such as the eSIM CA public key is under the control of the ECASD and cannot be modified by other actors of the TOE. Some capabilities of the ECASD (such as the generation of secrets) can be used by ISD-R and LPA.

The ECASD is supported by the platform functions. Its isolation is also supported by the Application Firewall provided by the Runtime Environment of the TOE.

*eUICC cloning* V2.1 Page 37 of 172

An off-card Actor may also try to use a legitimate Profile on an unauthorized eUICC, or on a simulator. The Protection Profile prevents cloning by guaranteeing the identity of the eUICC to an off-card Actor before a Profile can be downloaded, or during the usage of the eUICC. The objects used to prove the eUICC identity are controlled by the ECASD security domain.

*Application Note 6:* This PP does not define any means to prove the identity of the eUICC to an on-card application. Such functionality may be included in a future version of the PP.

### LPAd impersonation

Within the eUICC, the interfaces to connect to an LPAd are always present, even if the off- eUICC LPAd itself is not present. The attacker can exploit those interfaces to impersonate the LPAd (Man-in-the-middle, masquerade).

### Unauthorized access to the mobile network

An Actor may try to leverage upon flaws of the network authentication algorithms to gain access to network authentication keys, in order to later authenticate in place of a legitimate Profile.

### <u>“Second-level” threats</u>

An attacker may try to bypass the protections against the “first-level threats” described in previous section. This PP describes this as “second-level” threats.

**Figure 11 “Second Level Threats”**

*Logicalattacks*

An on-card malicious application, or an off-card Actor, may try to use unintended side-effects of legitimate eUICC functions or commands to bypass the protections of the TSF. This Protection Profile covers these threats in two different ways:

- The underlying RE protects the Security Domains within the TOE (ISD-R, ISD-P, ECASD) from other applications;
- The Platform code belonging to the TOE is not protected from applications by the RE, thus requiring explicit security objectives;
- Within the eUICC, the interfaces to connect to an LPAd are always present, even if the
V2.1 Page 38 of 172

off-eUICC LPAd itself is not present. The attacker can exploit a *logical* flaw in the interfaces to modify or disclose sensitive assets, or execute code.

### Physical attacks

An off-card Actor may try to bypass the platform TOE functions by several types of attacks. Typically, the off-card Actor may try to perform a side-channel analysis to leak the protected keys, or perform a fault injection to alter the behaviour of the TOE. This Protection Profile includes security objectives for the underlying IC and secure subsytem integrated in a SoC, which ensures protection against physical attacks. Within the eUICC, the interfaces to connect to an LPAd are always present, even if the LPAd itself is not present. The attacker can exploit a *physical* flaw in the interfaces to modify or disclose sensitive assets, or execute code.

V2.1 Page 39 of 172

# 2 Conformance Claims

## 2.1 CC Conformance Claims

This Protection Profile is conformant to Common Criteria 2022 release 1.

This Protection Profile is conformant to: -CC Part 1 [37], -CC Part 2 [38] (conformant), -CC Part 3 [39] (conformant), -CC Part 5 [40]. The assurance requirement of this Protection Profile is EAL4 augmented. Augmentation results from the selection of: -ALC_DVS.2 Sufficiency of security measures, -AVA_VAN.5 Advanced methodical vulnerability analysis, The following assurance requirement augmentation is optional but suggested: - ALC_FLR.2 Flaw Reporting Procedures. ADV_ARC is refined to add a particular set of verifications on top of the existing requirement. This PP does not claim conformance to any other PP.

## 2.2 Conformance Claims to this PP

This Protection Profile requires demonstrable conformance (as defined in [37]) of any ST or PP claiming conformance to this PP.

## 2.3 PP Conformance Claims

This Protection Profile:

- Requires composite evaluation atop an IC previously certified according to PP0084 [2] or PP0117 [34];
- Does not require a certified platform. The ST writer might use a previously certified JCS (according to the Protection Profile [1]) using composition, but they also may chose instead to: o add the runtime environment (that may use another technology than Java Card)
in the TOE, o transform the objectives OE.RE.* into objectives for the TOE, o add SFRs and demonstrate that the objectives are covered. *Application Note 7:*

The evaluation of cryptographic functions might be required at several steps of the evaluation:

- during the certification of the IC, for cryptographic operations provided by the IC such as the RNG;
- during the certification of the JCS platform, if composition is usedover a certified JCS;
- during the full product evaluation, for example, o when the TOE uses a non-evaluated RE that includes cryptographic functions,
V2.1 Page 40 of 172

o when the TOE is evaluated by composition over a RE that does not define telecom authentication algorithms (forcing the TOE to implement these algorithms on top of the RE).

# 3 Security Problem Definition

## 3.1 Assets

Assets are security-relevant elements to be directly protected by the TOE. They are divided into two groups. The first one contains the data created by and for the user (User data) and the second one includes the data created by and for the TOE (TSF data). For each asset it is specified the kind of risks they run.

Note that, while assets listed in the underlying Runtime Environment are not included in this Protection Profile, the ST writer shall still take into account every asset of [1].

### 3.1.1 User data

User data includes:

- User data controlled by the ISD-P: o At least one Network Authentication Application (part of D.PROFILE_CODE) and its associated parameters (D.PROFILE_NAA_PARAMS); o The PPR policy file and Enterprise Rules (optional) (D.PROFILE_RULES); o The file system (included in D.PROFILE_CODE); o The MNO-SD, which may include other applications, as well as:
- The identity associated with the profile (D.PROFILE_IDENTITY),
- The MNO-SD keyset (D.MNO_KEYS);
o The user codes that may be associated to the profile download (D.PROFILE_USER_CODES).

This Protection Profile aims at protecting the data and applications of the Profile, regardless of the format. Therefore, in the asset description, the format will not be detailed.

#### 3.1.1.1 Keys

Cryptographic keys owned by the Security Domains. All keys are to be protected from unauthorized disclosure and modification.

### D.MNO_KEYS

Keys used by MNO OTA Platform to request management operations from the ISD-P. The keys are loaded during provisioning and stored under the control of the MNO SD.

#### 3.1.1.2 Profile data

Data of the applications, like the data contained in an object, a static field of a package, a local variable of the currently executed method, or a position of the operand stack, including confidential sensitive data.

### D.PROFILE_NAA_PARAMS

Parameters used for network authentication, including keys. Such parameters may include for example elliptic curve parameters. Parameters are loaded during provisioning and storedunder the control of the ISD-P. They may be transmitted to the Telecom Framework, V2.1 Page 41 of 172

which contains the authentication algorithms. To be protected from unauthorized disclosure and unauthorized modification.

### D.PROFILE_IDENTITY

The International Mobile Subscriber Identity is the user credential when authenticating on a MNO’s network via an Authentication algorithm. The IMSI is a representation of the subscriber’s identity and will be used by the MNO as an index for the subscriber in itsHLR. Each IMSI is stored under the control of the ISD-P during provisioning. The IMSI shall be protected from unauthorized modification.

### D.PROFILE_RULES

Data describing the profile policy rules (PPRs) of a profile, and the Enterprise Rules (optional, SGP.22 v3.1 or higher). These rules are loaded during provisioning and stored under the control of the ISD-P. They are managed by the MNO OTA Platform. PPRs and Enterprise Rules shall be protected from unauthorized modification.

### D.PROFILE_USER_CODES (SGP.22)

This asset consists of: o the optional Activation Code that End User may use to initiate a Profile Download and Installation via the Local User Interface (LUId); o the hash of the optional Confirmation Code (Hashed Confirmation Code) that End User may use to confirm a Profile Download and Installation via the Local User Interface (LUId). Note that although these codes are input by End User at the LUId, which is outside of the TOE, the codes are sent to the TOE for signature (ex. euiccSigned2 data structure). To be protected from unauthorized modification.

#### 3.1.1.3 Profile code D.PROFILE_CODE

The profile applications include first and second level applications ([6]), in particular: o The MNO-SD and the Security Domains under the control of the MNO-SD (CASD, SSD); o The other applications that may be provisioned within the MNO-SD (network access applications, and so on). This asset also includes, by convention, the file system of the Profile. All these applications are under the control of the MNO SD. These assets have to be protected from unauthorized modification.

### 3.1.2 TSF data

The TSF data includes three categories of data:

- TSF code, ensuring the protection of Profile data;
- Management data, ensuring that the management of applications will enforce a set of rules (for example privileges, life-cycle, and so on);
V2.1 Page 42 of 172

- Identity management data, guaranteeing the identities of eUICC and remote actors.
#### 3.1.2.1 TSF Code

**D.T SF_CODE** The TSF Code distinguishes between o the ISD-R, ISD-Ps and ECASD; o the Platform code. All these assets have to be protected from unauthorized disclosure and modification. Knowledge of this code may allow bypassing the TSF. This concerns logical attacks at runtime in order to gain a read access to executable code, typically by executing an application that tries to read the memory area where a piece of code is stored. *Application Note 8:* o this does not include applications within the MNO-SD, which are part of the user
data (Profile applications); o the notion of unauthorized disclosure and modification is the same as used in [1].

#### 3.1.2.2 Management data D.PLATFORM_DATA

The data of the platform environment, like for instance, o the identifiers and privileges including SM-DS OID, MNO OID, SM-DP+ OID, and eIM Identifier (SGP.32); o the eUICC life-cycle state of the ISD-P security domain (see Annex A of [24]). This data may be partially implemented in the logic of ISD-R and the Platform code, instead of being “data” properly speaking. As a consequence, this asset is strongly linked with

D.TSF_CODE. To be protected from unauthorized modification.
### D.DEVICE_INFO

This asset includes the security-sensitive elements of Device Information data, such as the device type allocation code (TAC) or the device capabilities (ex. Support for updating of certificate revocation lists (CRLs)), that is provided to the eUICC by the LPAd/IPAd. To be protected from unauthorized modification.

### D.PLATFORM_RAT

Data describing the Rules Authorisation Table (RAT) of the eUICC. These rules are initialised at eUICC manufacturing time or during the initial device setup provided that there is no installed operational profile. The OEM or EUM is responsible for setting the content of the RAT. RAT is stored in the eUICC. To be protected from unauthorized modification.

#### 3.1.2.3 Identity management data

Identity management data is used to guarantee the authenticity of actor’s identities. It includes:

- EID, eUICC certificate and associated private key, which are used to guarantee the identity of the eUICC;
V2.1 Page 43 of 172

- ’eSIM CA certificate’;
- EUM’s certificates;
- eIM’s certificates and/or associated public keys which are used to verify the eUICC Packages sent by the eIM.
- Shared secrets used to generate credentials.
### D.SK.EUICC.ECDSA

The eUICC private key(s), stored in ECASD, used by the eUICC to prove its identity, generate shared secrets with remote actors, and generate signatures. It must be protected from unauthorized disclosure and modification.

### D.CERT.EUICC.ECDSA

Certificate(s) issued by the EUM for a specific, individual, eUICC. Certificates contain public keys PK.EUICC.ECDSA and are stored in ECASD. This certificate(s) can be verified using the EUM Certificate. The eUICC certificate(s) has to be protected from unauthorized modification.

### D.PK.CI.ECDSA

The ’eSIM CA public key (D.PK.CI.ECDSA) used to verify the certification chain of Euicc and remote actors. It is stored in ECASD. It must be protected from unauthorized modification. ECASD MAY contain several public keys belonging to the same Esim CA or different Esim CA. Each D.PK.CI.ECDSA SHALL be stored with information coming from the CERT.CI.ECDSA the key is included in, at least: o Certificate serial number: required to manage eSIM CA revocation by CRL; o eSIM CA Identifier: eSIM CA OID; o Subject Key Identifier: required to verify the Certification chain of the off-card entity.

### D.PK.EIM.ECDSA (SGP.32)

The eIM public key (PK.EIM.ECDSA) used to verify the eUICC Package signature. It is stored in ECASD. It must be protected from unauthorized modification. ECASD MAY contain several public keys belonging to different eIMs. Optionally, each PK.EIM.ECDSA MAY be stored with information coming from the CERT.EIM.ECDSA the key is included in, at least: o Certificate serial number; o eIM Identifier: eimID; o Subject Key Identifier: required to verify the Certification chain of the off-card entity.

### D.EID

The EID (eUICC-ID) uniquely identifies the eUICC. This identifier is set by the eUICC manufacturer and does not change during operational life of the eUICC. It is stored in ECASD. The EID is used as a key by SM-DP+ and SM-DS to identify eUICCs in their V2.1 Page 44 of 172

databases. The EID shall be protected from unauthorized modification.

### D.SECRETS

This asset includes: o the one-time keys of the eUICC and the SM-DP+: otSK.EUICC.ECKA, otPK.EUICC.ECKA, otSK.EUICC.ECKAeac (optional), otPK.EUICC.ECKAeac (optional) and otPK.DP.ECKA; o the shared secret (ShS) used to protect the Profile download; and o session keys (S-ENC and S-MAC) and the initial MAC chaining value. These asset shall be protected from unauthorized disclosure and modification.

### D.CERT.EUM.ECDSA

The Certificate(s) of the EUM (CERT.EUM.ECDSA). To be protected from unauthorised modification.

**D.CRLs** The optional certificate revocation lists (extract) stored in the eUICC. To be protected against unauthorised modification.
## 3.2 Users / Subjects

This section distinguishes between:

- users, which are entities external to the TOE that may access its services or interfaces;
- subjects, which are specific parts of the TOE performing specific operations. The subjects are subparts of the asset D.TSF_CODE.
All users and subjects are roles for the remainder of this PP.

### 3.2.1 Users U.SM-DP+

Role that prepares the Profiles and manages the secure download and installation of these Profiles onto the eUICC.

### U.SM-DS

Role that securely performs functions of discovery.

### U.MNO-OTA

An MNO platform for remote management of UICCs and the content of Enabled MNO Profiles on eUICCs.

### U.MNO-SD

V2.1 Page 45 of 172

A MNO-SD is a Security Domain part of the Profile, owned by the MNO, providing the Secured Channel to the MNO’s OTA Platform (U.MNO-OTA). It is used to manage the content of a Profile once the Profile is enabled. An eUICC can contain more than one MNO-SD.

### U.EIM (SGP.32)

Role that securely performs functions of Profile State Management Operations, eIM Configuration Operations and Profile Donwnload.

### U.End-User (SGP.22)

### The person using the Device.

### 3.2.2 SubjectsS.ISD-R

The ISD-R is responsible for the creation of new ISD-Ps and life-cycle management of all ISD-Ps. The ISD-R includes LPA/IPA Services that provides the necessary access to the services and data required by LPA/IPA functions. LPA/IPA Services are mandatory, regardless of the fact whether it is LPAe/IPAe or LPAd/IPAd which is active. The ISD-R acts also as an object. In this case, it is named SO.ISD-R.

### S.ISD-P

The ISD-P is the on-card representative of the SM-DP+ and is a secure container (Security Domain) for the hosting of a Profile. The ISD-P acts also as an object. In this case, it is named SO.ISD-P.

### S.ECASD

The Embedded UICC Controlling Authority Security Domain (ECASD) is responsible for secure storage of credentials required to support the required security domains on the eUICC.

### S.PPI

Profile Package Interpreter, an eUICC Operating System service that translates the Profile Package data as defined in eUICC Profile Package Specification [30] into an installed Profile using the specific internal format of the target eUICC.

### S.PRE

Profile Rules Enforcer (PRE), which enforces the reference Enterprise Rules and contains the Profile Policy Enabler (PPE). The PPE has two functions:

V2.1 Page 46 of 172

o Verification that a Profile containing PPRs is authorised by the RAT; o Enforcement of the PPRs of a Profile.

### S.TELECOM

The Telecom Framework is an Operating System service that provides standardised network authentication algorithms to the NAAs hosted in the ISD-Ps.

## 3.3 Threats

The two threat agents considered specifically in this Protection Profile are:

- An off-card Actor;
- An on-card application.
All two types of agents have a High attack potential. The off-card Actor may be any Actor using the external interfaces of the eUICC, whether they are intended or not to be used. The intended interfaces of the eUICC are:

- The interfaces with remote provisioning architecture or MNO (TLS interfaces (version
1.2 or later), OTA interfaces, mobile network);
- The interface with the communication module of the Device, which shall conform to the terminal requirements within [6];
- The interfaces with the LPAd.
The unintended interfaces of the eUICC are mainly the IC surface as defined in [7] (which may include voltage, electro-magnetism, temperature, and so on). The on-card application is stored on a MNO Profile and uses the following interfaces:

- APIs: o GP API, o APIs that may be dependent on the Runtime Environment such as the Java
Card API, SIM API ([15]), UICC API ([16]), USIM API ([17]), ISIM API ([18]));

- Policy enforcement interfaces (PRE, PPI);
- APDU buffer / global byte array;
- RE interfaces such as Java Card VM and Java Card RE.
An application may also try to compromise the TOE by directly using an unintended interface such as:

- eUICC memory (via a buffer overflow);
- Access to APDU buffer or global byte array when another application is selected.
This application may also be described as a “malicious on-card application” or “malicious application” in the remainder of this document. The Platform code itself is not considered a threat agent, since -Either the runtime environment will be previously certified according to [1]; -Or the runtime environment will be part of the TOE. In both cases, the IC and its embedded software will be previously certified according to PP0084 [2] or PP0117 [34].

V2.1 Page 47 of 172

||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile Non-confidential|
|---|---|---|---|
|3.3.1|• •|o o o o o o o o o o o o o o o|Unauthorized profile and platform management An off-card actor or on-card application may try to compromise the eUICC by trying to perform: Either unauthorized Profile Management (typically accessing or modifying the content of a profile, for example altering a downloaded profile before installation, or leaking the network authentication parameters stored in the profile); Or unauthorized Platform Management (typically trying to disable an enabled profile or trying to add unauthorized eIM to the eUICC (SGP.32)). T.UNAUTHORIZED-PROFILE-MNG A malicious on-card application: modifies or discloses profile data belonging to ISD-P or MNO-SD; executes or modifies operations from profile applications (ISD-P, MNO-SD and applications controlled by MNO-SD); modifies or discloses the ISD-P or MNO-SD application. Such threat typically includes for example: direct access to fields or methods of the Java objects; exploitation of the APDU buffer and global byte array. The PP does not address the following cases: An application within a ISD-P tries to compromise its own MNO-SD; An application within a ISD-P tries to compromise another application under the control of its own MNO-SD or ISD-P. These cases are considered the responsibility of the MNO, since they only compromise their own profile, without any side-effect on other MNO profiles. The PP addresses the following cases: An application within a ISD-P tries to compromise another MNO-SD or ISD-P; An application within a ISD-P tries to compromise an application under the control of another MNO-SD or ISD-P; An application within a ISD-P tries to compromise its own ISD-P. The first two cases have an impact on other MNO profiles for trivial reasons. Directly threatens the assets: D.MNO_KEYS, D.TSF_CODE (ISD-P), D.PROFILE_*; T.UNAUTHORIZED-PLATFORM-MNG A malicious on-card application: modifies or discloses data of the ISD-R or PRE; executes or modifies operations from ISD-R or PRE; modifies the rules authorisation table (RAT) stored in the PRE Such a threat typically includes for example: direct access to fields or methods of the Java objects; exploitation of the APDU buffer and global byte array; Directly threatened assets are D.TSF_CODE, D.PLATFORM_DATA and D.PLATFORM_RAT. By altering the behaviour of ISD-R or PRE, the attacker indirectly threatens the provisioning status of the eUICC, thus also threatens the same assets as T.UNAUTHORIZED-PROFILE-|
|||MNG.||
|V2.1|||Page 48 of 172|

### T.PROFILE-MNG-INTERCEPTION

An off-card or on-card actor alters or eavesdrops the transmission between eUICC and SM-DP+ (ES8+), or eUICC and MNO OTA Platform (ES6), Device and eUICC in case of RPM (UpdateMetadataRequest) ), or eIM and eUICC in case of eUICC Package (PSMO or eCO) in order to: o disclose, replace or modify the content of a profile during its download to the eUICC; o download a profile on the eUICC without authorization; o replace or modify the content of a command from SM-DP+ or MNO OTA platform; o replace or modify the content of Profile Metadata (ex. The Profile Policy Rules (PPR), Enterprise Rules, …) data when updated by the MNO OTA platform or by RPM request; o Replace or modify the content of eUICC Package (SGP.32). NOTE: the attacker may be an on-card application intercepting transmissions to the security domains, or an off-card actor intercepting OTA transmissions or interface between the eUICC and the Device. Directly threatens the assets: D.MNO_KEYS, D.TSF_CODE (ISD-P and ISD-R),

D.PROFILE_*.
### T.PROFILE-MNG-ELIGIBILITY

An off-card or on-card actor alters or eavesdrops the transmission between eUICC and SM- DP+ (ES8+), or alters the Device Information when provided from the LPAd/IPAd to the eUICC, in order to compromise the eligibility of the eUICC, for example: o downgrade the security of the profile sent to the eUICC by claiming compliance to a previous version of the specification, or lack of cryptographic support; o obtain an unauthorized profile by modifying the Device Info or eUICC identifier. NOTE: the attacker may be an on-card application intercepting transmissions to the security domains, or an off-card actor intercepting OTA transmissions or interface between the eUICC and the Device. Directly threatens the assets: D.TSF_CODE, D.DEVICE_INFO, D.EID.

### 3.3.2 Identity tampering T.UNAUTHORIZED-IDENTITY-MNG

A malicious on-card application: o discloses or modifies data belonging to the “Identity management data” or the “TSF Code” asset category:

- discloses or modifies D.SK.EUICC.ECDSA, D.SECRETS,
- modifies D.CERT.EUICC.ECDSA, D.PK.CI.ECDSA, D.EID,
D.CERT.EUM.ECDSA, D.CRLs, D.PK.EIM.ECDSA (SGP.32),
- modifies the generation method (part of D.TSF_CODE) for shared secrets, one- time keys or session keys (i.e. methods used to generate D.SECRETS);
o discloses or modifies functionalities of the ECASD (part of D.TSF_CODE). Such a threat typically includes for example: o direct access to fields or methods of the Java objects o exploitation of the APDU buffer and global byte array o impersonation of an application, of the Runtime Environment, or modification of V2.1 Page 49 of 172

privileges of an application Directly threatens the assets: D.TSF_CODE, D.SK.EUICC.ECDSA,

D.SECRETS, D.CERT.EUICC.ECDSA, D.PK.CI.ECDSA, D.EID,
D.CERT.EUM.ECDSA, D.CRLs, D.PK.EIM.ECDSA (SGP.32).
### T.IDENTITY-INTERCEPTION

An off-card actor or on-card application may try to intercept credentials, either on- card or off-card, in order to o use them on another eUICC or on a simulator o modify them / replace them with other credentials. This includes on-card interception of: o the shared secrets used in profile download (D.SECRETS) o the eUICC-ID (D.EID) This does not include: o off-card or on-card interception of SM-DP+ credentials during profile download (taken into account by T.PROFILE-MNG-INTERCEPTION) Directly threatens the assets: D.SECRETS, D.EID.

### 3.3.3 eUICC cloning T.UNAUTHORIZED-eUICC

An off-card actor achieves the installation of a legitimate profile on an unauthorized eUICC, or on any other unauthorized platform (for example a simulator or soft SIM). This involves targeting assets used to provide eUICC identity: the objects controlled by the ECASD (EUICC private key and EID), the ECASD code (D.TSF_CODE (ECASD)), and the generation of SCP03t-related key material (D.SECRETS). Directly threatens the assets: D.TSF_CODE (ECASD), D.SK.EUICC.ECDSA,D.EID,

D.SECRETS.
### 3.3.4 LPAd/IPAd impersonation T.LPAd-INTERFACE-EXPLOIT

An off-card actor exploits the interfaces to LPAd/IPAd (interfaces ES10a, ES10b and ES10c (SGP.22)) to: o either impersonate the LPAd/IPAd (Man-in-the-middle, masquerade), or o exploit a flaw in the interface to modify or disclose sensitive assets, or execute code (extension of T.LOGICAL-ATTACK and T.PHYSICAL-ATTACK targeting specifically the interfaces to LPAd/IPAd). The attacker could thus perform unauthorised profile and platform management, for instance by circumventing the End User confirmation (SGP.22) needed for such actions, execute eUICCMemoryReset (SGP.32), or Add Initial eIM (SGP.32). The attacker could also compromise the eligibility check process by compromising the Device Information that is normally passed on from the LPA/IPAd to the eUICC before profile download and installation. The difference to the threats T.UNAUTHORIZED-PROFILE-MNG, T.UNAUTHORIZED- PLATFORM-MNG, and T.PROFILE-MNG-ELIGIBILITY, is on the interfaces used to perform the attack (ES10a,b,c). Directly threatened asset: D.DEVICE_INFO, D.PLATFORM_DATA.

V2.1 Page 50 of 172

### 3.3.5 Unauthorized access to the mobile network T.UNAUTHORIZED-MOBILE-ACCESS

An off-card actor or on-card application tries to leverage upon flaws of the network authentication algorithms (e.g., Milenage and Tuak) to gain access to network authentication keys, in order to later authenticate on the mobile network of a MNO in place of a legitimate Profile.. Directly threatens the assets: D.PROFILE_NAA_PARAMS.

### 3.3.6 Second level threats T.LOGICAL-ATTACK

An on-card application bypasses the Platform security measures by logical means, in order to disclose or modify sensitive data when they are processed by the Platform: o IC and OS software o Runtime Environment (for example provided by JCS) o the Profile Rules Enforcer o the Profile Package Interpreter o the Telecom Framework (accessing Network Authentication Parameters). An example of such a threat would consist of using buffer overflows to access confidential data manipulated by native libraries. This threat also includes cases of unauthorized code execution by applications. Directly threatens the assets: D.TSF_CODE,

D.PROFILE_NAA_PARAMS, D.PROFILE_RULES, D.PLATFORM_DATA,
D.PLATFORM_RAT.
### T.PHYSICAL-ATTACK

The off-card actor discloses or modifies the design of the TOE, its sensitive data or application code by physical (as opposed to logical) tampering means. This threat includes environmental stress, IC failure analysis, electrical probing, unexpected tearing, and side channels. That also includes the modification of the TOE runtime execution through alteration of the intended execution order of (set of) instructions through physical tampering techniques. Directly threatens: all assets.

## 3.4 Organisational Security Policies

### 3.4.1 Life-cycle OSP.LIFE-CYCLE

The TOE must enforce the eUICC life-cycle defined in [24]. In particular: o There is a limit on the number of ISD-Ps enabled at a time:

- if the eUICC supports MEP, the limit is greater than one
- otherwise, the limit is one
o The eUICC must enforce the profile policy rules (PPR) in case a profile state change is attempted (installation, disabling or deletion of a profile), except during the memory reset or test memory reset functions: in this case, the eUICC may disable and delete the currently enabled profile, even if a PPR states that the profile

V2.1 Page 51 of 172

cannot be disabled or deleted; o The eUICC must enforce the rules authorisation table (RAT) before a profile containing PPRs is authorised to be installed on the eUICC.

## 3.5 Assumptions

### 3.5.1 Device assumptions A.TRUSTED-PATHS-LPAd-IPAd

It is assumed that the interfaces ES10a, ES10b and ES10c (SGP.22) are trusted paths between the eUICC and LPAd/IPAd, when LPAd/IPAd is present and active. It is also assumed that the LPAd/IPAd is a trusted component. It is assumed that LPAd has a means to authenticate the End User (SGP.22). It is assumed that LPAd/IPAd is protected against misuse. It is assumed that the Device manufacturer is securing the following operations (SGP.32):

- Add of an initial eIM Configuration Data by the IPA.
- Complete removal of eIM Configuration Data by the IPA.
### 3.5.2 Miscellaneous A.ACTORS

Actors of the infrastructure (eSIM CA, EUM, SM-DP+, SM-DS, eIM (SGP.32), and MNO) securely manage their own credentials and otherwise sensitive data. In particular for the overall mobile authentication mechanism defined in 3GPP TS 33.102 [22] to be secure, certain properties need to hold that are outside the scope of the eUICC. In particular, subscriber keys need to be strongly generated and securely managed. The following assumptions are therefore stated: o The key K is randomly generated during profile preparation and is securely transported to the Authentication Centre belonging to the MNO; o The random challenge RAND is generated with sufficient entropy in the Authentication Centre belonging to the MNO; o The Authentication Centre belonging to the MNO generates unique sequence numbers SQN, so that each quintuplet can only be used once; o Triplets / Quintets¹are communicated securely between MNOs for roaming.

### A.APPLICATIONS

The applications shall comply with the security guidelines document for the used platform (operating system). These guideline must substantially describe the application writing style and the platform security mechanisms (e.g. security domains, application firewall) that shall be used to ensure that the applications do not harm the TOE.

1 The authentication process in 3GPP systems involves the use of authentication vectors (which are either a quintet or a triplet:

- Quintet, UMTS authentication vector: temporary authentication and key agreement data. A quintet consists of five elements: a) a network challenge RAND, b) an expected user response XRES, c) a cipher key CK, d) an integrity key IK and e) a network authentication token AUTN.
- Triplet, GSM authentication vector: temporary authentication and key agreement data. A triplet consists of three elements: a) a network challenge RAND, b) an expected user response SRES and c) a cipher key Kc.
V2.1 Page 52 of 172

# 4 Security Objectives

## 4.1 Security objectives for the TOE

### 4.1.1 Platform support functions O.PRE-PPI

The TOE shall provide the functionalities of platform management (loading, installation, enabling, disabling, and deletion of applications) in charge of the life-cycle of the whole eUICC and installed applications, as well as the corresponding authorization control, provided by the Profile Rules Enforcer (PRE) and the Profile Package Interpreter (PPI). In particular, the PRE ensures that: o There is a limit on the number of ISD-Ps enabled at a time:

- if the eUICC supports MEP, the limit is greater than one
- otherwise, the limit is one
o Verification that a Profile containing PPRs is authorised by the RAT; o Enforcement of the PPRs of a Profile. o Enforcement of the reference Enterprise Rule. The PPI translates the Profile Package data as defined in eUICC Profile Package Specification [30] into an installed Profile using the specific internal format of the target eUICC. This functionality shall rely on the Runtime Environment secure services for package loading, application installation and deletion. *Application Note 9:* The PRE and PPI will in practice be tightly connected with the rest of the TOE, which in return shall very likely rely on the PRE and PPI for the effective enforcement of some of its security functions. The Platform guarantees that only the ISD-R or the Mobile Service Providers (SM-DP+, MNO) owning a Security Domain with the appropriate privilege can manage the applications on the card associated with its Security Domain. This is done accordingly with PPR and RAT. The actor performing the operation must beforehand authenticate with the Security Domain.

### O.eUICC-DOMAIN-RIGHTS

The TOE shall ensure that unauthorized actors shall not get access or changepersonalized MNO-SD keys. Modification of this Security Domain keyset is restricted to its corresponding owner (MNO OTA Platform). In the same manner, the TOE shall ensure that only the legitimate owner of each Security Domain can access or change its confidential or integrity-sensitive data, such as for instance identity management data (for ECASD) or D.PROFILE_NAA_PARAMS (for ISD-P). This domain separation capability relies upon the Runtime Environment protection of applications.

### O.SECURE-CHANNELS

The TOE shall maintain secure channels between o ISD-R and SM-DP+;ISD-R and eIM (SGP.32) The TOE shall ensure at any time:

V2.1 Page 53 of 172

o that incoming messages are properly provided unaltered to the corresponding Security Domain; o that any response messages are properly returned to the off-card entity. Communications shall be protected from unauthorized disclosure, modification and replay. This protection mechanism shall rely on the communication protection measures provided by the Runtime Environment (which includes protections of the SCPs) and the PPE/PPI (see O.PPE-PPI).

### O.INTERNAL-SECURE-CHANNELS

The TOE ensures that the communication shared secrets transmitted from the ECASD to the ISD-R or ISD-P are protected from unauthorized disclosure or modification. This protection mechanism shall rely on the communication protection measures provided by the Runtime Environment.

### 4.1.2 eUICC proof of identity O.PROOF_OF_IDENTITY

The TOE ensures that the eUICC is identified by a unique EID, based on the hardware identification of the eUICC. The eUICC must provide a cryptographic means to prove its identity to off-card actors, based on this EID. *Application Note 10:* This proof may, for instance, be obtained by including the EID value in the eUICC certificate, which is signed by the eUICC Manufacturer.

### 4.1.3 Platform services O.OPERATE

The PRE, PPI and Telecom framework belonging to the TOE shall ensure the correct operation of their security functions. *Application Note 11:* Startup of the TOE (TSF-testing) can be covered by FPT_TST.1. As in [1], this SFR component is not mandatory. Testing could also occur randomly. Self-tests may become mandatory in order to comply with other certification programs.

### O.API

The Platform code belonging to the TOE shall provide an API to o provide atomic transaction to its services, and o control the access to its services. The TOE must prevent the unauthorised use of commands.

### 4.1.4 Data protection O.DATA-CONFIDENTIALITY

The TOE shall avoid unauthorised disclosure of the following data when stored and manipulated by the TOE: o D.SK.EUICC.ECDSA; o D.SECRETS; V2.1 Page 54 of 172

||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile Non-confidential|
|---|---|---|---|
|||o • • o o o • o • • • • o • • • o • • • • • • • • o o|The secret keys which are part of the following keysets: D.MNO_KEYS, D.PROFILE_NAA_PARAMS. Application Note 12: Amongst the components of the TOE, PRE, PPI and Telecom Framework must protect the confidentiality of the sensitive data they process, while applications must use the protection mechanisms provided by the Runtime Environment. This objective includes resistance to side channel attacks. O.DATA-INTEGRITY The TOE shall avoid unauthorised modification of the following data when managed or manipulated by the TOE: The following keysets: D.MNO_KEYS; Profile data: D.PROFILE_NAA_PARAMS, D.PROFILE_IDENTITY, D.PROFILE_RULES, D.PROFILE_USER_CODES; Management data: D.PLATFORM_DATA, D.DEVICE_INFO, D.PLATFORM_RAT; Identity management data: D.SK.EUICC.ECDSA, D.CERT.EUICC.ECDSA, D.PK.CI.ECDSA, D.EID, D.CERT.EUM.ECDSA, D.CRLs, D.SECRETS, D.PK.EIM.ECDSA (SGP.32). Application Note 13: Amongst the components of the TOE, Platform Support Functions and Telecom Framework must protect the integrity of the sensitive data they process, while applications must use the integrity protection mechanisms provided by the Runtime Environment.|
|4.1.5||O.ALGORITHMS|Connectivity The TOE shall provide a mechanism for the authentication to the mobile networks.|
|V2.1|||Page 55 of 172|

## 4.2 Security Objectives for the Operational Environment

### 4.2.1 ActorsOE.CI

The eSIM CA is a trusted third-party for the purpose of authentication of the entities of the system. The eSIM CA provides certificates for the EUM, SM-DS and SM-DP+. The eSIM CA must ensure the security of its own private keys.

### OE.SM-DP+

The SM-DP+ shall be a trusted actor responsible for the data preparation and the associated OTA servers. The SM-DP+ site must be accredited following GSMA SAS. It must ensure the security of the profiles it manages and loads into the eUICC, including but not limited to: o MNO keys including OTA keys (telecom keys either generated by the SM-DP+ or by the MNO), o Application Provider Security Domain keys (APSD keys), o Controlling Authority Security Domain keys (CASD keys). The SM-DP+ must ensure that any key used in ISD-P are securely generated before they are transmitted to the eUICC. The SM-DP+ must ensure that any key used in ISD-P are not compromised before they are transmitted to the eUICC. The security of the ISD-P token verification keys must be ensured by a well defined security policy that covers generation, storage, distribution, destruction and recovery. This policyis enforced by the SM-DP+ in collaboration with the personalizer. *Application Note 14:* The SM-DP+ replaces the OE.PERSONALIZER as defined in [4]

### OE.SM-DS

The SM-DS shall be a trusted actor responsible for the Discovery Service. The SM-DS site must be accredited following GSMA SAS. The SM-DS has secure communication channels with SM-DP+ or another SM-DS. The SM-DS must ensure the security of credentials received from the SM-DP+ or another SM-DS.

### OE.MNO

The MNOs must ensure that any key used in the profile (ISD-P, MNO SD, and any other SSD) are securely generated before they are transmitted on the eUICC via the MNO OTA Platform. The MNOs must ensure that any key used in the profile (ISD-P, MNO SD, and any other SSD) are not compromised before they are transmitted on the eUICC via the MNO OTA Platform. Administrators of the mobile operator OTA servers shall be trusted people. They shall be trained to use and administer those servers. They have the means and the equipment to perform their tasks. They must be aware of the sensitivity of the assets they manage and the responsibilities associated with the administration of OTA servers. OTA Platform communication on ES6 makes use of at least a minimum security settings defined for ES5 in [3], section 2.4.

V2.1 Page 56 of 172

### Application Note 15:

One possible realisation of this assumption is the enforcement of security rules defined in an OTA server security guidance document with regular site inspections to check the applicability of the rules.

### OE.EIM (SGP.32)

The eIM shall ensure the authenticity and integrity for its generated eUICC Packages containing Profile State Management Operations (PSMO) or eIM Configuration Operations (eCO). Administrators of the eIM shall be trusted people.

### 4.2.2 Platform OE.IC.PROOF_OF_IDENTITY

The underlying IC used by the TOE is uniquely identified.

### OE.IC.SUPPORT

The IC embedded software shall support the following functionalities: o (1) It does not allow the TSFs to be bypassed or altered and does not allow access to low-level functions other than those made available by the packages of the API. That includes the protection of its private data and code (against disclosure or modification). o (2) It provides secure low-level cryptographic processing to Profile Rules Enforcer, Profile Package Interpreter, and Telecom Framework (S.PRE, S.PPI, and

S.TELECOM).
o (3) It allows the S.PRE, S.PPI, and S.TELECOM to store data in “persistent technology memory” or in volatile memory, depending on its needs (for instance, transient objects must not be stored in non-volatile memory). The memory model is structured and allows for low-level control accesses (segmentation fault detection). o (4) It provides a means to perform memory operations atomically for S.PRE, S.PPI, and S.TELECOM. *Application Note 16:* NOTE: Equivalent to OE.SCP-SUPPORT of [1].

### OE.IC.RECOVERY

If there is a loss of power while an operation is in progress, the underlying IC must allow the TOE to eventually complete the interrupted operation successfully, or recover to a consistent and secure state.

### OE.RE.PRE-PPI

The Runtime Environment shall provide secure means for card management activities, including: o load of a package file, o installation of a package file, o extradition of a package file or an application, o personalization of an application or a Security Domain, V2.1 Page 57 of 172

o deletion of a package file or an application, o privileges update of an application or a Security Domain, o *Application Note 17:*

This PP does not require full compliance to [1], but Java Card Systems certified under [1] fully meet this objective. The ST writer may translate this objective by reusing the security objectives of [1] related to the following threats: T.DELETION, T.INSTALL.

### OE.RE.SECURE-COMM

The Runtime Environment shall provide means to protect the confidentiality and integrity of applications communication. *Application Note 18:*

This objective requires in particular that the runtime environment provides o an Application Firewall; o Cryptographic functions that applications may use to actually protect the exchanged information This PP does not require full compliance to [1], but Java CardSystems certified under [1] fully meet this objective. The ST writer may translate this objective by reusing the security objectives related to the following threats from [1]: T.CONFID-APPLI-DATA and T.INTEG-APPLI-DATA.

### OE.RE.API

The Runtime Environment shall ensure that native code can be invoked only via an API. *Application Note 19:*

This PP does not require full compliance to [1], but Java Card Systems certified under [1] fully meet this objective. The ST writer may translate this objective by reusing the security objectives of [1] related to the following threats: T.CONFID-JCS-CODE, T.INTEG-JCS- CODE, T.CONFID-JCS-DATA, T.INTEG-JCS-DATA.

### OE.RE.DATA-CONFIDENTIALITY

The Runtime Environment shall provide a means to protect at all times the confidentiality of the TOE sensitive data it processes. *Application Note 20:*

This PP does not require full compliance to [1], but Java Card Systems certified under [1] fully meet this objective. The ST writer may translate this objective by o reusing the security objectives of [1] related to the following threats: T.CONFID- APPLI-DATA; o refining the ADV_ARC “non-bypassability” requirements to explicit the coverage of side channel attacks by the security architecture of the ST TOE.

### OE.RE.DATA-INTEGRITY

The Runtime Environment shall provide a means to protect at all times the integrity of the TOE sensitive data it processes.

V2.1 Page 58 of 172

### Application Note 21:

This PP does not require full compliance to [1], but Java Card Systems certified under [1] fully meet this objective. The ST writer may translate this objective by reusing the security objectives of [1] related to the following threats: T.INTEG-APPLI-DATA, T.INTEG-APPLI- DATA.LOAD, T.INTEG-APPLI-CODE, T.INTEG-APPLI-CODE.LOAD

### OE.RE.IDENTITY

The Runtime Environment shall ensure the secure identification of the applications it executes. *Application Note 21.1:*

This PP does not require full compliance to [1], but Java Card Systems certified under [1] fully meet this objective. The ST writer may translate this objective by reusing the security objectives of [1] related to the following threats: T.SID.1, T.SID.2

### OE.RE.CODE-EXE

The Runtime Environment shall prevent unauthorized code execution by applications. *Application Note 22:*

This PP does not require full compliance to [1], but Java Card Systems certified under [1] fully meet this objective. The ST writer may translate this objective by reusing the security objectives of [1] related to the following threats: T.EXE-CODE.1, T.EXE-CODE.2, T.EXE- CODE-REMOTE and T.NATIVE.

### OE.TRUSTED-PATHS-LPAd-IPAd

The interfaces ES10a, ES10b and ES10c (SGP.22) are trusted paths between the eUICC and LPAd/IPAd, when LPAd/IPAd is present and active. LPAd/IPAd are trusted components and LPAd/IPAd are protected against misuse. LPAd has a means to authenticate the End User. The Device manufacturer is securing the following operations:

- Add of an initial eIM Configuration Data by the IPA.
- Complete removal of eIM Configuration Data by the IPA.
### 4.2.3 Profile OE.APPLICATIONS

The applications shall comply with the security guidelines document for the platform (operating system) used. These guideline must substantially describe the application writing style and the platform security mechanisms (e.g. security domains, application firewall) that shall be used to ensure that the applications do not harm the TOE. *Application Note 23:* The use of these guidelines aims to provide a reasonable assurance that an application will not pose a security risk to another application loaded on this product, even before considering the security features provided by the platform. This objective implies the objective OE.VERIFICATION from the JCS Protection Profile ([1]). *Application Note 24:*

In the case when GlobalPlatform is the used platform, the guidelines of [5] shall be applied.

### OE.MNO-SD

V2.1 Page 59 of 172

||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile Non-confidential|
|---|---|---|---|
||||The Security Domain U.MNO-SD must use the secure channel SCP80/81 provided by the TOE according to [3].|
|4.3|||Security Objectives Rationale|
|4.3.1|4.3.1.1|o o o o o o o|Threats Unauthorized profile and platform management T.UNAUTHORIZED-PROFILE-MNG This threat is covered by requiring authentication and authorization from the legitimate actors: O.PRE-PPI and O.eUICC-DOMAIN-RIGHTS ensure that only authorized and authenticated actors (SM-DP+ and MNO OTA Platform) will access the Security Domains functions and content; OE.SM-DP+ and OE.MNO protect the corresponding credentials when used off- card. The on-card access control policy relies upon the underlying Runtime Environment, which ensures confidentiality and integrity of application data (OE.RE.DATA-CONFIDENTIALITY and OE.RE.DATA-INTEGRITY). The authentication is supported by corresponding secure channels: O.SECURE-CHANNELS and O.INTERNAL-SECURE-CHANNELS provide a secure channel for communication with SM-DP+ and a secure channel for communication with MNO OTA Platform. These secure channels rely upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE- COMM). Since the MNO-SD Security Domain is not part of the TOE, the operational environment has to guarantee that it will use securely the SCP80/81 secure channel provided by the TOE (OE.MNO-SD). In order to ensure the secure operation of the Application Firewall, the following objectives for the operational environment are also required: compliance to security guidelines for applications (OE.APPLICATIONS). T.UNAUTHORIZED-PLATFORM-MNG This threat is covered by requiring authentication and authorization from the legitimate actors: O.PRE-PPI and O.eUICC-DOMAIN-RIGHTS ensure that only authorized and authenticated actors will access the Security Domains functions and content. OE.SM-DP+ and OE.EIM (SGP.32) protect the corresponding credentials when used off- card. The on-card access control policy relies upon the underlying Runtime Environment, which ensures confidentiality and integrity of application data (OE.RE.DATA-CONFIDENTIALITY and OE.RE.DATA-INTEGRITY). In order to ensure the secure operation of the Application Firewall, the following objectives for the operational environment are also required: compliance to security guidelines for applications (OE.APPLICATIONS). T.PROFILE-MNG-INTERCEPTION Commands and profiles are transmitted by the SM-DP+ to its on-card representative (ISD-P), while profile data (including meta-data such as PPRs) is also transmitted by the MNO OTA Platform to its on-card representative (MNO-SD) by means of RPM requests from Profile owner to ISD-R (UpdateMetadataRequest), or by means of PSMO commands from eIM to ISD-R (SGP.32). Consequently, the TSF ensures: o Security of the transmission to the Security Domain (O.SECURE-CHANNELS and|
|V2.1|||Page 60 of 172|

O.INTERNAL-SECURE-CHANNELS) by requiring authentication from SM-DP+ and MNO OTA Platforms, and protecting the transmission from unauthorized disclosure, modification and replay. These secure channels rely upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE- COMM).
Since the MNO-SD Security Domain is not part of the TOE, the operational environment has to guarantee that it will securely use the SCP80/81 secure channel provided by the TOE (OE.MNO-SD). OE.SM-DP+, OE.MNO and OE.EIM (SGP.32) ensure that the credentials related to the secure channels will not be disclosed when used by off-card actors.

**T.PROFILE-MNG-ELIGIBILITY** Device Info and eUICCInfo2, transmitted by the eUICC to the SM-DP+, are used by the SM-DP+ to perform the Eligibility Check prior to allowing profile download onto the eUICC. Consequently, the TSF ensures: o Security of the transmission to the Security Domain (O.SECURE-CHANNELS and
O.INTERNAL-SECURE-CHANNELS) by requiring authentication from SM-DP+, and protecting the transmission from unauthorized disclosure, modification and replay. These secure channels rely upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM).
OE.SM-DP+ ensures that the credentials related to the secure channels will not be disclosed when used by off-card actors.

O.DATA-INTEGRITY and OE.RE.DATA-INTEGRITY ensure that the integrity of Device Info and eUICCInfo2 is protected at the eUICC level.
#### 4.3.1.2 Identity tampering

**T.UNAUTHORIZED-IDENTITY-MNG** O.PRE-PPI and O.eUICC-DOMAIN-RIGHTS coversthis threat by providing an access control policy for ECASD content and functionality. The on- card access control policy relies upon the underlying Runtime Environment, which ensures confidentiality and integrity of application data (OE.RE.DATA-CONFIDENTIALITY and OE.RE.DATA-INTEGRITY). OE.RE.IDENTITY ensures that at the Java Card level, the applications cannot impersonate other actors or modify their privileges.
**T.IDENTITY-INTERCEPTION** O.INTERNAL-SECURE-CHANNELS ensures the secure transmission of the shared secrets from the ECASD to ISD-R and ISD-P. These secure channels rely upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM). OE.CI ensures that the eSIM CA will manage securely its credentials off-card.
#### 4.3.1.3 eUICC cloning

**T.UNAUTHORIZED-eUICC** O.PROOF_OF_IDENTITY guarantees that the off-card actor can be provided with a cryptographic proof of identity based on an EID.
O.PROOF_OF_IDENTITY guarantees this EID uniqueness by basing it on the eUICC hardware identification (which is unique due to OE.IC.PROOF_OF_IDENTITY).
#### 4.3.1.4 LPAd impersonation

**T.LPAd-INTERFACE-EXPLOIT** OE.TRUSTED-PATHS-LPAd-IPAd ensures that the interfaces ES10a, ES10b and ES10c (SGP.22) are trusted paths to the LPAd/IPA.
V2.1 Page 61 of 172

#### 4.3.1.5 Unauthorized access to the mobile network

**T.UNAUTHORIZED-MOBILE-ACCESS** The objective O.ALGORITHMS ensures that a profile may only access the mobile network using a secure authentication method, which prevents impersonation by an attacker.
#### 4.3.1.6 Second level threats

**T.LOGICAL-ATTACK** This threat is covered by controlling the information flow between Security Domains and the PRE, PPI, the Telecom Framework or any native/OS part of the TOE. As such it is covered: o by the APIs provided by the Runtime Environment (OE.RE.API); o by the APIs of the TSF (O.API); the APIs of Telecom Framework, PRE and PPI shall ensure atomic transactions (OE.IC.SUPPORT). Whenever sensitive data of the TOE are processed by applications, confidentiality and integrity must be protected at all times by the Runtime Environment (OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA-INTEGRITY). However these sensitive data are also processed by the PPE, PPI and the Telecom Framework, which are not protected by these mechanisms. Consequently, o the TOE itself must ensure the correct operation of PRE, PPI and Telecom Framework (O.OPERATE), and o PRE, PPI and Telecom Framework must protect the confidentiality and integrity of the sensitive data they process (O.DATA-CONFIDENTIALITY, O.DATA- INTEGRITY). The following objectives for the operational environment are also required: o prevention of unauthorized code execution by applications (OE.RE.CODE-EXE), o compliance to security guidelines for applications (OE.APPLICATIONS).
**T.PHYSICAL-ATTACK** This threat is countered mainly by physical protections which rely on the underlying Platform and are therefore an environmental issue. The security objectives OE.IC.SUPPORT and OE.IC.RECOVERY protect sensitive assets of the Platform against loss of integrity and confidentiality and especially ensure the TSFs cannot be bypassed or altered. In particular, the security objective OE.IC.SUPPORT provides functionality to ensure atomicity of sensitive operations, secure low level access control and protection against bypassing of the security features of the TOE. In particular, it explicitly ensures the independent protection in integrity of the Platform data. Since the TOE cannot only rely on the IC protection measures, the TOE shall enforce any necessary mechanism to ensure resistance against side channels (O.DATA- CONFIDENTIALITY). For the same reason, the Runtime Environment (to which Java Card System can be an implementation) security architecture must cover side channels (OE.RE.DATA-CONFIDENTIALITY).
### 4.3.2 Organisational Security Policies

#### 4.3.2.1 Life-cycle

**OSP.LIFE-CYCLE** O.PRE-PPI ensures that there is a single ISD-P enabled at a time if the eUICC supports only SEP (Single Enabled Profile). The profile deletion capability relies on the secure application deletion mechanisms provided by OE.RE.PRE-PPI.

O.OPERATE contributes to this OSP by ensuring that the Platform security functions are always enforced.
V2.1 Page 62 of 172

### 4.3.3 Assumptions

#### 4.3.3.1 Device assumptions

**A.TRUSTED-PATHS-LPAd-IPAd** This assumption is upheld by OE.TRUSTED-PATHS-LPAd- IPAd.
#### 4.3.3.2 Miscellaneous

**A.ACTORS** This assumption is upheld by objectives OE.CI, OE.SM-DP+, OE.MNO, OE.SM- DS and OE.EIM (SGP.32) which ensure that credentials and otherwise sensitive data will be managed correctly by each actor of the infrastructure.
**A.APPLICATIONS** This assumption is directly upheld by objective OE.APPLICATIONS.
### 4.3.4 SPD and Security Objectives

|Threats|Security Objectives|Rationale|
|---|---|---|
|T.UNAUTHORIZE D- PROFILE-MNG|O.eUICC-DOMAIN-RIGHTS, OE.SM-DP+, OE.MNO, O.PRE-PPI, O.SECURE-CHANNELS, OE.APPLICATIONS, O.INTERNAL-SECURE- CHANNELS, OE.RE.SECURE-COMM, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY, OE.MNO-SD|Section 4.3.1|
|T.UNAUTHORIZE D- PLATFORM- MNG|O.eUICC-DOMAIN-RIGHTS, O.PRE-PPI, OE.APPLICATIONS, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY, OE.SM-DP+, OE.EIM (SGP.32)|Section 4.3.1|
|T.PROFILE- MNG- INTERCEPTION|OE.SM-DP+, OE.MNO, O.SECURE-CHANNELS, O.INTERNAL-SECURE-CHANNELS, OE.RE.SECURE- COMM, OE.MNO-SD, OE.EIM (SGP.32)|Section 4.3.1|
|T.PROFILE- MNG- ELIGIBILITY|OE.SM-DP+, OE.RE.SECURE-COMM, O.SECURE- CHANNELS, O.INTERNAL- SECURE-CHANNELS, OE.RE.DATA- INTEGRITY, O.DATA-INTEGRITY|Section 4.3.1|
|T.UNAUTHORIZE D- IDENTITY-MNG|O.eUICC-DOMAIN-RIGHTS, O.PRE-PPI, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY, OE.RE.IDENTITY|Section 4.3.1|
|T.IDENTITY- INTERCEPTIO N|OE.CI, O.INTERNAL-SECURE- CHANNELS, OE.RE.SECURE-COMM|Section 4.3.1|
|T.UNAUTHORIZED-eUICC|O.PROOF_OF_IDENTITY, OE.IC.PROOF_OF_IDENTI TY|Section 4.3.1|
|T.LPAd- INTERFACE- EXPLOIT|OE.TRUSTED-PATHS-LPAd-IPAd|Section 4.3.1|
|T.UNAUTHORIZE D- MOBILE- ACCESS|O.ALGORITHMS|Section 4.3.1|

V2.1 Page 63 of 172

T.LOGICAL-ATTACK O.DATA-CONFIDENTIALITY, O.DATA-Section 4.3.1
INTEGRITY, <u>O.API</u>, <u>OE.APPLICATIONS</u>,

<u>O.OPERATE</u>, <u>OE.RE.API</u>, <u>OE.RE.CODE-EXE</u>, <u>OE.IC.SUPPORT</u>, <u>OE.RE.DATA-</u> <u>CONFIDENTIALITY</u>, <u>OE.RE.DATA-INTEGRITY</u>
<u>T.PHYSICAL-ATTACK OE.IC.SUPPORT</u>, <u>OE.IC.RECOVERY</u>, <u>O.DATA-Section 4.3.1</u>
<u>CONFIDENTIALITY</u>, <u>OE.RE.DATA-</u> <u>CONFIDENTIALITY</u>

**Table 1 Threats and Security Objectives – Coverage**

**Table 2 Void**

### Organisational Security Security Objectives Rationale

### Policies

OSP.LIFE-CYCLE O.PRE-PPI, OE.RE.PRE-PPI, Section 4.3.2

<u>O.OPERATE</u>
**Table 3 OSPs and Security Objectives – Coverage**

**Table 4 Void**

|Assumptions|Security Objectives for the Operational Environment|Rationale|
|---|---|---|
|A.TRUSTED-PATHS- LPAd-IPAd|OE.TRUSTED-PATHS-LPAd-IPAd|Section 4.3.3|
|A.ACTORS|OE.CI, OE.SM-DP+, OE.MNO, OE.EIM (SGP.32), OE.SM-DS|Section 4.3.3|
|A.APPLICATIONS|OE.APPLICATIONS|Section 4.3.3|

**Table 5 Assumptions and Security Objectives for the Operational Environment – Coverage**

**Table 6 Void**

V2.1 Page 64 of 172

# 5 Extended requirements

### No extended requirements are used.

# 6 Security Requirements

In order to define the Security Functional Requirements, Part 2 of the Common Criteria was used. Some Security Functional Requirements have been refined. The refinements are described below the associated SFR. The refinement operation is used to add detail to a requirement, and, thus, further restricts a requirement. These refinements are interpretation refinement, and are described as an extra paragraph, starting with the word “Refinement”. The selection operation is used to select one or more options provided by the CC in stating a requirement. Selections having been made by the PP author are denoted as underlined text. Selections to be filled in by the ST author appear in square brackets with an indication that a selection is to be made [selection:] and are italicised. The assignment operation is used to assign a specific value to an unspecified parameter, such as the length of a password. Assignments having been made by the PP author are denoted by showing as bold text. Assignments to be filled in by the ST author appear in square brackets with an indication that an assignment is to be made [assignment:] and are italicised. In some cases the assignment made by the PP authors defines a selection to be performed by the ST author. Thus this text is both bold and italicised (see for example the SFR FCS_COP.1/Mobile_network). In some other cases the assignment made by the PP authors defines an assignment to be performed by the ST author. Thus this text is both bold and italicized (see for example the SFR FIA_UID.1/EXT). The iteration operation is used when a component is repeated with varying operations. Iteration is denoted by showing a slash “/”, and the iteration indicator after the component identifier. NOTE: There are specific operations related to the SGP.32 [36] or SGP.22 [24] specification. These operations are indicated by referencing the appropriate specifications. In the case where the TOE supports the functionality of both specifications then both operations should be performed, indicating the appropriate specifications.

## 6.1 Security Functional Requirements

### 6.1.1 Introduction

This Protection Profile defines the following security policies:

- Secure Channel Protocol information flow control SFP,
- Platform services information flow control SFP,
- ISD-R content access control SFP,
- ECASD access control SFP.
All roles used in security policies are defined either as users or subjects in Section 3.2.

V2.1 Page 65 of 172

|6.1.1.1|of the TOE.||(U.MNO-SD, which is an application on the eUICC).|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile Secure Channel Protocol information flow control SFP|A role is defined as a user if it does not belong to the TOE, or as a subject if it is a part Users can be remote (U.SM-DP+, U.MNO OTA Platform, U.EIM (SGP.32)) or local|||Non-confidential|
|---|---|---|---|---|---|---|---|---|
|||PP TOE •|Commands from and of the TSF (the keysets:|remote to local secure channel (SCP-SGP22, SCP80, SCP81) U.SM-DP+|Secure Channel Protocol information flow control SFP These secure channels are built upon security attributes of the users D.MNO_KEYS|, D.SECRETS|U.MNO-SD actors of the TOE are transmitted in) U.MNO-OTA||
|6.1.1.2||and References for more details).||Platform services information flow control SFP||Figure 12 Secure Channel Protocol Information flow control SFP The TOE shall support SCP-SGP22, SCP80, SCP81 (see section Terms and definitions|||
|V2.1||||||Figure 13 Platform services information flow control SFP||Page 66 of 172|

|6.1.1.3|||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile ISD-R content access control SFP||Non-confidential|
|---|---|---|---|---|---|
|6.1.1.4 6.1.1.5|Void|PP TOE • AID •|ECASD access control SFP. (not mandatory)|Figure 14: ISD-R content access control SFP Figure 15 Void ECASD access control SFP Local access to S.ECASD functions is restricted to S.ECASD itself and S.ISD-R based on its Further subjects can be allowed local access in the ST for the purpose of key renewal||
|V2.1|||||Page 67 of 172|

|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile|Non-confidential|
|---|---|
|6.1.1.6||
|V2.1|Page 68 of 172|

**Figure 16 ECASD access control SFP**

#### Security attributes used in SFRs

|Security attribute|Details|Relationship to assets|
|---|---|---|
|AID|The AID is an identifier for the applications in a JCS runtime environment. As this Protection Profile does not mandate JCS, the ST writer may use another, equivalent, mean to identify applications.|The AID belongs to the runtime environment (is an asset of the JCS Protection Profile [1])|
|ISD-P state|The state of the subject S.ISD-P. The possible value for this state are: • ENABLED • DISABLED • INSTALLED • SELECTABLE|This attribute is a part of the D.PLATFORM_DATA described in section 3.1.2.2 Management data|
|PPR|The Profile Policy Rules are associated to a given S.ISD-P and are used by the TOE to assess whether an ISD-P disabling or deletion is authorized. PPR may include one or several of the following rules: • (PPR1) ‘Disabling of this Profile is not allowed’ • (PPR2) ‘Deletion of this Profile is not allowed’|This attribute is described as part of D.PROFILE_RULES in section 3.1.1.2 Profile data|
|Reference Enterprise Rule|The Reference Enterprise Rule is associated to a given S.ISD-P and is used by the TOE to assess whether other ISD- Ps enablement is authorized. If MEP is supported, it is possible that multiple Enterprise profiles are enabled at a time. Then, only the Reference Enterprise Rule is considered.|This attribute is described as part of D.PROFILE_RULES in section 3.1.1.2 Profile data|
|Enterprise Rule RAT|A rule stored in an Enterprise Profile that can be used by the Profile Owner to restrict End User controllability for enabling and installing Profiles on Enterprise Capable Devices. The Rules Authorisation Table is installed at eUICC personalization time and is used by the PPE and the LPA to determine whether or not a Profile that contains PPRs is authorised and can be installed on the eUICC.|This attribute is described as part of D.PROFILE_RULES in section 3.1.1.2 Profile data|

|Keysets and session keys (D.MNO_KEYS, D.SECRETS)|Keysets are used by the TOE to build secure channels between remote actors and their local counterparts on the eUICC.|These attributes (D.MNO_KEYS, D.SECRETS) are defined in section 3.1.1.1 Keys|
|---|---|---|
|CERT.DPauth. E CDSA CERT.DPpb.EC DSA|Certificates of U.SM-DP+ that are used by the TOE to authenticate this user. These certificates are issued by the eSIM CA. The TOE can verify this certificate using the eSIM CA public key.|These attributes are not assets of this Protection Profile. The eSIM CA public key is described as the asset D.PK.CI.ECDSA in section 3.1.2.3 Identity management data|
|SM-DP+ OID MNO OID|SM-DP+ OID is the identification of the default SM-DP+. This value can be empty, in which case either the SM-DS discovery procedure or the SM-DP+ address contained in an Activation Code have to be used. The default SM-DP+ address can be modified or deleted during the lifetime of the eUICC; Memory Reset resets the SM– DP+ OID to its initial value. MNO OID is the identification of the MNO owner of the Profile. Once thisinformation is associated to the Profile, it remains unchanged during the Profile’s life-time.|These attributes included in the D.PLATFORM_DATA described in section 3.1.2.2 Management data|
|CERT.DSauth. ECDSA|Certificates of U.SM-DS that are used by the TOE to authenticate this user. These certificates are issued by the eSIM CA. The TOE can verify this certificate using the eSIM CA public key.|These attributes are not assets of this Protection Profile. The eSIM CA public key is described as the asset D.PK.CI.ECDSA in section 3.1.2.3 Identity management data|
|SM-DS OID(s)|SM-DS OID is the identification Root SM- DS. The Root SM-DS address(es) are unique and filled in the eUICC. The Root SM-DS(s) are configured at the time of Device manufacture and is invariant.|These attribute is included in the D.PLATFORM_DATA described in section 3.1.2.2 Management data.|
|eIM ID|eIM ID is the identification of the associated eIM.|These attribute is included in the D.PLATFORM_DATA described in section 3.1.2.2 Management data|

V2.1 Page 69 of 172

|EID|The EID is the identifier of the physical eUICC on which the TOE is implemented.|The EID is a hardware identifier and is not part of the assets of this protection profile.|
|---|---|---|
|CERT.EIM.EC DSA (SGP.32)|Certificates of U.EIM that are used by the The eIM public key is TOE to authenticate this user. The TOE can described as the asset verify this certificate using the eIM public key D.PK.EIM.ECDSA in|section 3.1.2.3 Identity management data|

**Table 7 Definition of the security attributes**

### 6.1.2 Identification and authentication

This package describes the identification and authentication measures of

### the TOE: The TOE must:

- identify the remote user U.SM-DP+ by its SM-DP+ OID;
- identify the remote user U.MNO-OTA by its MNO OID;identify the on-card user
U.MNO-SD by its AID, according to [33];
- identify the remote user U.EIM by its eIM Identifier (SGP.32). The TOE must:
- authenticate U.SM-DP+ using CERT.DPauth.ECDSA;
- authenticate U.MNO-OTA via SCP80/81 using the keyset loaded in the MNO profile;
- authenticate U.EIM using PK.EIM.ECDSA (SGP.32).
U.MNO-SD is not authenticated by the TOE. It is created on the eUICC during the profile download and installation by the U.SM-DP+. For this reason, the U.MNO-SD is bound to the internal subject S.ISD-P and this binding requires the U.SM-DP+ authentication. During the operational life of the TOE, U.MNO-SD acts on behalf of
U.MNO-OTA, thus requiring U.MNO- OTA authentication. The TOE shall bind the off-card and on-card users to internal subjects:
- U.SM-DP+ is bound to S.ISD-R;
- U.MNO-OTA is bound to U.MNO-SD, and U.MNO-SD is bound to the S.ISD-P managing the corresponding MNO profile;
- U.EIM is bound to S.ISD-R (SGP.32).
The TOE shall eventually provide a means to prove its identity to off-card users.

### FIA_UID.1/EXT Timing of identification

**FIA_UID.1.1/EXT** The TSF shall allow o **application selection** o **requesting data that identifies the eUICC**

V2.1 Page 70 of 172

o **[assignment: *list of additional TSF mediated actions*].** On behalf of the user to be performed before the user is identified.

**FIA_UID.1.2/EXT** The TSF shall require each user to be successfully identified before allowing any other TSF-mediated actions on behalf of that user.

### Application Note 25:

This SFR is related to the identification of the following external (remote) users of the TOE:

- U.SM-DP+;
- U.MNO-OTA;
- U.EIM (SGP.32).
The identification of the only local user (U.MNO-SD) is addressed by the FIA_UID.1/MNO- SD SFR.

Application selection is authorized before identification since it may be required to provide the identification of the eUICC to the remote user. **FIA_UAU.1/EXT Timing of authentication**

**FIA_UAU.1.1/EXT** The TSF shall allow o **application selection** o **requesting data that identifies the eUICC** o **user identification** o **[assignment: *list of additional TSF mediated actions*]** on behalf of the user to be performed before the user is authenticated.

**FIA_UAU.1.2/EXT** The TSF shall require each user to be successfully authenticated before allowing any other TSF-mediated actions on behalf of that user.

### Application Note 26:

This SFR is related to the authentication of the following external (remote) users of the TOE:

- U.SM-DP+;
- U.MNO-OTA;
- U.EIM (SGP.32).
As the cryptographic mechanisms used for the authentication may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFRs.

The ST writer shall add FCS_COP.1 requirements to include the requirements stated by [24]:

- A U.SM-DP+ must be authenticated by verifying its ECDSA signature, using the public key included in its certificates (CERT.DPauth.ECDSA and
V2.1 Page 71 of 172

CERT.DPpb.ECDSA), as wellas the public key of the CI (D.PK.CI.ECDSA).

- U.MNO-OTA must be authenticated using a SCP80 secure channel according to [12] using the parameters defined in [3] section 2.4.3, or optionally SCP81 according to [13] using the parameters defined in [3] section 2.4.4 (The keyset used for this operation is distributed according to FCS_CKM.2/SCP-MNO).
- U.EIM must be authenticated by verifying its ECDSA signature using the public key PK.EIM.ECDSA included in its certificate (CERT.EIM.ECDSA).
Regarding the use of ECDSA signature verification, the underlying elliptic curve cryptography must be compliant with at least one of the elliptic curves referenced for that purpose in SGP.22 [24] and/or SGP.32 [36].

### FIA_USB.1/EXT User-subject binding

**FIA_USB.1.1/EXT** The TSF shall associate the following user security attributes with subjects acting on the behalf of that user: o **SM-DP+ OID is associated to S.ISD-R, acting on behalf of U.SM-DP+;** o **MNO OID is associated to U.MNO-SD, acting on behalf of U.MNO-OTA;** o **SM-DS OID is associated to S.ISD-R, acting on behalf of U.SM-DS;** o ***[selection: eIM ID is associated to S.ISD-R, acting on behalf of U.EIM, no*** ***other associations].*** **FIA_USB.1.2/EXT** The TSF shall enforce the following rules on the initial association of user security attributes with subjects acting on the behalf of users: o **Initial association of SM-DP+ OID and MNO OID requires U.SM-DP+ to be** **authenticated via “CERT.D**P**auth.ECDSA”;** o **Initial association of SM-DS OID requires U.SM-DS to be authenticated via** **“CERT.D**S**auth.ECDSA”;** o ***[selection: Initial association of eIM ID requires U.EIM to be authenticated*** ***via CERT.EIM.ECDSA (SGP.32), no other initial associations].***

**FIA_USB.1.3/EXT** The TSF shall enforce the following rules governing changes to the user security attributes associated with subjects acting on the behalf of users: o **change of SM-DP+ OID requires U.SM-DP+ to be authenticated via** **“CERT.DPauth.ECDSA”;** o **change of MNO OID is not allowed;** o **change of SM-DS OID requires U.SM-DS to be authenticated via** **“CERT.DSauth.ECDSA”;** o ***[selection: change of eIM ID requires U.EIM to be authenticated via*** ***“CERT.EIM.ECDSA (SGP.32), no other changes].***

### Application Note 27:

This SFR is related to the binding of external (remote) users to local subjects or users of the TOE:

- U.SM-DP+ binds to a subject (S.ISD-R);
- U.SM-DS binds to a subject (S.ISD-R)
- U.MNO-OTA binds to an on-card user (U.MNO-SD);
V2.1 Page 72 of 172

||• •|||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile U.EIM binds to a subject (S.ISD-R). The ST writer must be aware that U.MNO-SD is not a subject of the TOE, but an external on- card user acting on behalf of U.MNO-OTA, which is an external off-card user; and to apply the correct selections depending on the specification (SGP.22 and/or SGP.32). This SFR is related to the following commands: Initial association of the D.MNO_KEYS keyset is performed by the ES8+.ConfigureISDP command.|Non-confidential|
|---|---|---|---|---|---|
||• • •|FIA_UAU.4.1/EXT o o o IoT specifications.|between the eUICC and U.SM-DP+ Application Note 28: U.SM-DP+; U.MNO-OTA; U.EIM (SGP.32).|FIA_UAU.4/EXT Single-use authentication mechanisms authentication mechanism used to open a secure communication channel U.MNO-OTA [Selection: none, U.EIM (SGP.32)] This SFR is related to the authentication of external (remote) users of the TOE: The ST writer shall choose the selections related to SGP.32 if the TOE supports eSIM for FIA_UID.1/MNO-SD Timing of identification|The TSF shall prevent reuse of authentication data related to the|
|V2.1|U.MNO-|[assignment:|FIA_UID.1.1/MNO-SD FIA_UID.1.2/MNO-SD Application Note 29: FDP_ACF.1/ISDR),|The TSF shall allow list of TSF-mediated actions before the user is identified. allowing any other TSF-mediated actions on behalf of that user. This SFR is related to the identification of the local user U.MNO-SD only. The identification of remote users is addressed by the FIA_UID.1/EXT SFR. It should be noted that the U.MNO-SD is identified but not authenticated. However, SD is installed on the TOE by the U.SM-DP+ via the subject S.ISD-R (see and the binding between authentication of U.SM-DP+, as described in FIA_USB.1/EXT.|] on behalf of the user to be performed The TSF shall require each user to be successfully identified before U.SM-DP+ and S.ISD-R requires Page 73 of 172|

### FIA_USB.1/MNO-SD User-subject binding

**FIA_USB.1.1/MNO-SD** The TSF shall associate the following user security attributes with subjects acting on the behalf of that user: **The AID is associated to the S.ISD-** **P acting on behalf of U.MNO-SD**.

**FIA_USB.1.2/MNO-SD** The TSF shall enforce the following rules on the initial association of user security attributes with subjects acting on the behalf of users: **Initial** **association of AID requires U.SM-DP+ to be authenticated via** **CERT.DPauth.ECDSA**.

**FIA_USB.1.3/MNO-SD** The TSF shall enforce the following rules governing changes to the user security attributes associated with subjects acting on the behalf of users: **no** **change of AID is allowed**.

### Application Note 30:

This SFR is related to the identification of the local user U.MNO-SD.

Being a local but external user of the TOE, the U.MNO-SD is bound to the S.ISD-R which is responsible for its installation during the “Profile download and install”. This profile installation is controlled by the ISD-R content access control SFP (see FDP_ACC.1/ISDR). Being performed by the S.ISD-R, it requires authentication of the

U.SM-DP+. In order to perform operations such as PPR update, U.MNO-OTA authenticates, then sends a command to U.MNO-SD, which transmits it to S.ISD-P. The identification does not depend on direct authentication of the MNO OTA Platform, but on the authentication of the S.ISD-R: The S.ISD-R installs a profile which includes a
U.MNO-SD and associated keyset. **FIA_ATD.1/Base User attribute definition** **FIA_ATD.1.1/Base** The TSF shall maintain the following list of security attributes belonging to individual users: o **CERT.DPauth.ECDSA, CERT.DPpb.ECDSA, and SM-DP+ OID belonging to**
**U.SM-DP+;**
o **MNO OID belonging to U.MNO-OTA;** o **AID belonging to U.MNO-SD;** o **CERT.DSauth.ECDSA and SM-DS OID belonging to U.SM-DS;** o ***[selection: CERT.EIM.ECDSA and eIM ID belonging to U.EIM, no*** ***additional attributes].***

### FIA_API.1 Authentication Proof of Identity

**FIA_API.1.1** The TSF shall provide a **cryptographic authentication mechanism** **based on the EID of the eUICC** to prove the identity of the **TOE** by including the following properties **the EID value in the eUICC certificate** to an external entity.

V2.1 Page 74 of 172

### Application Note 31:

This proof is obtained by including the EID value in the eUICC certificate, which is signed by the eUICC Manufacturer.

### 6.1.3 Communication

This package describes how the TSF shall protect communications with external

users. The TSF shall enforce secure channels (FTP_ITC.1/SCP and

FTP_ITC.2/SCP):

- between U.SM-DP+ and S.ISD-R;
- between U.MNO-OTA and U.MNO-SD.
These secure channels are used to import commands and objects, thus requiring that these commands and objects are consistently interpreted by the TSF (FPT_TDC.1/SCP).

These secure channels are established according to a security policy (*Secure Channel* *Protocol Information flow control SFP* described in FDP_IFC.1/SCP and FDP_IFF.1/SCP). This policy specifically requires protection of the confidentiality (FDP_UCT.1/SCP) and integrity (FDP_UIT.1/SCP) of transmitted information.

- The TSF must use cryptographic means to enforce this protection, and securely manage the associated keysets:generation and deletion of D.SECRETS (FCS_CKM.1/SCP-SM and FCS_CKM.6/SCP-SM);
- distribution and deletion of D.MNO_KEYS (FCS_CKM.2/SCP-MNO and FCS_CKM.6/SCP- MNO).
### FDP_IFC.1/SCP Subset information flow control

**FDP_IFC.1.1/SCP** The TSF shall enforce the **Secure Channel Protocol information** **flow control SFP** on o **users/subjects/objects:**

- **U.SM-DP+ and SO.ISD-R, SO.ISD-P**
- **U.MNO-OTA and U.MNO-SD**
o **information: transmission of commands**.

### FDP_IFF.1/SCP Simple security attributes

**FDP_IFF.1.1/SCP** The TSF shall enforce the **Secure Channel Protocol information** **flow control SFP** based on the following types of subject and information security attributes: o **users/subjects/objects:**

- **U.SM-DP+, SO.ISD-P and SO.ISD-R, with security attribute D.SECRETS**
- **U.MNO-OTA and U.MNO-SD, with security attribute D.MNO_KEYS**
o **information: transmission of commands**.

**FDP_IFF.1.2/SCP** The TSF shall permit an information flow between a controlled

V2.1 Page 75 of 172

subject and controlled information via a controlled operation if the following rules hold: o **The TOE shall permit communication between U.MNO-OTA and U.MNO-** **SD in a SCP80 or SCP81 secure channel.**

**FDP_IFF.1.3/SCP** The TSF shall enforce the [assignment: *additional information flow* *control SFP rules*].

**FDP_IFF.1.4/SCP** The TSF shall explicitly authorise an information flow based on the following rules: [assignment: *rules, based on security attributes, that explicitly* *authorise information flows*].

**FDP_IFF.1.5/SCP** The TSF shall explicitly deny an information flow based on the following rules: o **The TOE shall reject communication between U.SM-DP+ and S.ISD-R if it** **is not performed in a SCP-SGP22 secure channel.**

### Application Note 32:

More details on the secure channels can be found in [24]

- For SM-DP+: Section 5.5
- For MNO-SD: Section 5.4
### FTP_ITC.1/SCP Inter-TSF trusted channel

**FTP_ITC.1.1/SCP** The TSF shall provide a communication channel between itself and another trusted IT product that is logically distinct from other communication channels and provides assured identification of its end points and protection of the channel data from modification or disclosure.

**FTP_ITC.1.2/SCP** The TSF shall permit <u>another trusted IT product</u> to initiate communication via the trusted channel.

**FTP_ITC.1.3/SCP** The TSF shall initiate communication via the trusted channel for [assignment: *list of functions for which a trusted channel is required*].

### Application Note 33:

As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [24]:

- The secure channels to SM-DP+ must be SCP-SGP22 secure channels. Identification of endpoints is addressed by the use of AES according to [11] Amendment F using the parameters defined in [24], sections 2.6 and 5.5.
- SCP80 must be provided to build secure channels to MNO OTA Platform (section
5.4 of [24]). The TSF may also permit to use a SCP81 secure channel to perform the same functions than the SCP80 secure channel.
V2.1 Page 76 of 172

### Related keys are:

- either generated on-card (D.SECRETS); see FCS_CKM.1/SCP-SM for further details,
- or distributed along with the profile (D.MNO_KEYS); see FCS_CKM.2/SCP-MNO for further details.
In terms of commands, the TSF shall permit remote actors to initiate communication via a trusted channel in the following cases:

- The TSF shall permit the SM-DP+ to open a SCP-SGP22 secure channel to transmit the following operations: o ES8+.InitialiseSecureChannel o ES8+.ConfigureISDP o ES8+.StoreMetadata o ES8+.ReplaceSessionKeys o ES8+.LoadProfileElements.
- The TSF shall permit the LPAd/IPAd to transmit the following operations: o ES10a.GetEuiccConfiguredData (SGP.22 v3.1 or higher) o ES10a.GetEuiccConfiguredAddresses (SGP.22 v2.x) o ES10a.SetDefaultDpAddress (SGP.22) o ES10b.SetDefaultDpAddress (SGP.32) o ES10b.PrepareDownload o ES10b.LoadBoundProfilePackage o ES10b.GetEUICCChallenge o ES10b.GetEUICCInfo o ES10b.ListNotification o ES10b.RetrieveNotificationsList o ES10b.RemoveNotificationFromList o ES10b.AuthenticateServer o ES10b.CancelSession o ES10b.LoadEuiccPackage (SGP.32) o ES10b.AddInitialEim (SGP.32) o ES10b.GetCerts (SGP.32) o ES10b.ImmediateEnable (SGP.32) o ES10b.ProfileRollback (SGP.32) o ES10b.ConfigureImmediateProfileEnabling (SGP.32) o ES10b.GetEimConfigurationData (SGP.32) o ES10b.GetProfilesInfo (SGP.32) o ES10c.GetProfilesInfo (SGP.22) o ES10c.EnableProfile (SGP.22) o ES10c.DisableProfile (SGP.22) o ES10c.DeleteProfile (SGP.22)
V2.1 Page 77 of 172

o ES10c.eUICCMemoryReset (SGP.22) o ES10b.GetEID (SGP.32) o ES10c.GetEID (SGP.22) o ES10c.SetNickname (SGP.22) o ES10b.GetRAT

- The TSF may permit the LPAd/IPAd to transmit the following operations: o ES10b.LoadCRL (SGP.22 V2.x) o ES10c.LPA alerting (SGP.22 v3.1 or higher) o ES10c.VerifySmdsResponse (SGP.22 v3.1 or higher) o ES10b.LoadRPMPackage (SGP.22 v3.1 or higher) o ES10b.PrepareDeviceChange (SGP.22 v3.1 or higher) o ES10b.VerifyDeviceChange (SGP.22 v3.1 or higher) o ES10b.eUICCMemoryReset (SGP.32) o ES10b.ExecuteFallbackMechanism (SGP.32) o ES10b.ReturnFromFallback (SGP.32) o ES10b.EnableEmergencyProfile (SGP.32) o ES10b.DisableEmergencyProfile (SGP.32) o ES10b.GetConnectivityParameters (SGP.32)
- The TSF shall permit the remote OTA Platform to open a SCP80 or SCP81 secure channel to transmit the following operation: o ES6.UpdateMetadata.
### FDP_ITC.2/SCP Import of user data with security attributes

**FDP_ITC.2.1/SCP** The TSF shall enforce the **Secure Channel Protocol information flow** **control SFP** when importing user data, controlled under the SFP, from outside of the TOE.

**FDP_ITC.2.2/SCP** The TSF shall use the security attributes associated with the imported user data.

**FDP_ITC.2.3/SCP** The TSF shall ensure that the protocol used provides for the unambiguous association between the security attributes and the user data received.

**FDP_ITC.2.4/SCP** The TSF shall ensure that interpretation of the security attributes of the imported user data is as intended by the source of the user data.

**FDP_ITC.2.5/SCP** The TSF shall enforce the following rules when importing user data controlled under the SFP from outside the TOE: [assignment: *additional importation* *control rules*].

### FPT_TDC.1/SCP Inter-TSF basic TSF data consistency

**FPT_TDC.1.1/SCP** The TSF shall provide the capability to consistently interpret o **Commands from U.SM-DP+ and U.MNO-OTA**

V2.1 Page 78 of 172

||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile Non-confidential|
|---|---|---|---|
||• •|o o o o o o o o o o o o o o o o o o o o o o o o o o o o o o o o|Downloaded objects from U.SM-DP+ and U.MNO-OTA when shared between the TSF and another trusted IT product. FPT_TDC.1.2/SCP The TSF shall use [assignment: list of interpretation rules to be applied by the TSF] when interpreting the TSF data from another trusted IT product. Application Note 34: The commands related to the SFRs FPT_TDC.1/SCP, FDP_IFC.1/SCP, FDP_IFF.1/SCP and the Downloaded objects related to this SFR FPT_TDC.1/SCP are listed below: SM-DP+ commands ES8+.InitialiseSecureChannel ES8+.ConfigureISDP ES8+.StoreMetadata ES8+.ReplaceSessionKeys ES8+.LoadProfileElements LPAd/IPAd commands ES10a.GetEuiccConfiguredData (SGP.22 v3.1 or higher) ES10a.GetEuiccConfiguredAddresses (SGP.22 v2.x) ES10a.SetDefaultDpAddress (SGP.22) ES10b.SetDefaultDpAddress (SGP.32) ES10b.PrepareDownload ES10b.LoadBoundProfilePackage ES10b.GetEUICCChallenge ES10b.GetEUICCInfo ES10b.ListNotification ES10b.RetrieveNotificationsList ES10b.RemoveNotificationFromList ES10b.LoadCRL (SGP.22 V2.x) ES10b.AuthenticateServer ES10b.CancelSession ES10b.LoadEuiccPackage (SGP.32) ES10b.AddInitialEim (SGP.32) ES10b.GetCerts (SGP.32) ES10b. ImmediateEnable (SGP.32) ES10b.ProfileRollback (SGP.32) ES10b.ConfigureAutomaticProfileEnabling (SGP.32) ES10b.GetEimConfigurationData (SGP.32) ES10b.GetProfilesInfo (SGP.32) ES10c.GetProfilesInfo (SGP.22) ES10c.EnableProfile ES10c.DisableProfile ES10c.DeleteProfile|
|V2.1|||Page 79 of 172|

o ES10b.eUICCMemoryReset (SGP.32) o ES10c.eUICCMemoryReset (SGP.22) o ES10b.GetEID (SGP.32) o ES10c.GetEID (SGP.22) o ES10c.SetNickname (SGP.22) o ES10b.GetRAT o ES10c.LPA alerting (SGP.22 v3.1 or higher) o ES10c.VerifySmdsResponse (SGP.22 v3.1 or higher) o ES10b.LoadRPMPackage (SGP.22 v3.1 or higher) o ES10b.PrepareDeviceChange (SGP.22 v3.1 or higher) o ES10b.VerifyDeviceChange (SGP.22 v3.1 or higher) o ES10b.ExecuteFallbackMechanism (SGP.32) o ES10b.ReturnFromFallback (SGP.32) o ES10b.EnableEmergencyProfile (SGP.32) o ES10b.DisableEmergencyProfile (SGP.32) o ES10b.GetConnectivityParameters (SGP.32)

- Downloaded objects from SM-DP+ o Session keys o Profile Metadata (including PPR data)
- MNO commands o ES6.UpdateMetadata
- Downloaded objects from MNO OTA Platform o Profile Metadata (including PPR data and Enterprise Rules (optional).
### FDP_UCT.1/SCP Basic data exchange confidentiality

**FDP_UCT.1.1/SCP** The TSF shall enforce the **Secure Channel Protocol information** **flow control SFP** to <u>receive</u> user data in a manner protected from unauthorised disclosure.

### Application Note 35:

This SFR is related to the protection of:

- Profiles downloaded from SM-DP+.
As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [24].

### Related keys are:

- either generated on-card (D.SECRETS): see FCS_CKM.1/SCP-SM for further details;
- or distributed along with the Profile (D.MNO_KEYS); see FCS_CKM.2/SCP-MNO for further details.
V2.1 Page 80 of 172

|||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile||Non-confidential|
|---|---|---|---|---|---|---|
||FDP_UIT.1.1/SCP FDP_UIT.1.2/SCP Application Note 36: • • • Related keys are: • details; •|FDP_UIT.1/SCP Data exchange integrity flow control SFP deletion, insertion and replay This SFR is related to the protection of: for further details.|to modification, deletion, insertion and replay Profiles downloaded from SM-DP+; FCS_CKM.1/SCP-SM Cryptographic key generation|The TSF shall enforce the receive errors. Commands received from SM-DP+ and MNO OTA Platform;|user data in a manner protected from The TSF shall be able to determine on receipt of user data, whether has occurred. PPR and Enterprise Rules (optional) received from the MNO OTA Platform. As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [24]. either generated on-card (D.SECRETS): see FCS_CKM.1/SCP-SM for further or distributed along with the Profile (D.MNO_KEYS); see FCS_CKM.2/SCP-MNO|Secure Channel Protocol information modification,|
|[|(ECKA) assignment [36]] Application Note 37: • FCS_COP.1 SFR.|FCS_CKM.1.1/SCP-SM :|a specified cryptographic key generation algorithm This key generation mechanism is used to generate U.SM-DP+ public key otPK.DP.ECKA. FCS_CKM.2/SCP-MNO Cryptographic key distribution|and specified cryptographic key sizes|The TSF shall generate cryptographic keys in accordance with 256 at least one elliptic curve referenced in SGP.22 [24] and/or SGP.32 D.SECRETS keyset via the ES8+.InitialiseSecureChannel command, using the The Elliptic Curve cryptography used for this key agreement may be provided by the underlying Platform. Consequently this PP does not include the corresponding|Elliptic Curves Key agreement that meet the following:|
|V2.1||||||Page 81 of 172|
||||FCS_CKM.6/SCP-SM Cryptographic key destruction||||
||FCS_CKM.6.1/SCP-SM FCS_CKM.6.2/SCP-SM|key destruction method [assignment: meets the following: [assignment:|The TSF shall destroy D.SK.EUICC.ECDSA and D.PK.CI.ECDSA FCS_CKM.6/SCP-MNO Cryptographic key destruction|CERT.DPpb.ECDSA, CERT.DSauth.ECDSA, D.CERT.EUICC.ECDSA, when [selection: [assignment: other circumstances for key or keying material destruction The TSF shall destroy cryptographic keys and keying material specified by FCS_CKM.6.1/SCP-SM in accordance with a specified cryptographic list of standards].|D.SECRETS, CERT.DPauth.ECDSA, cryptographic key destruction method|no longer needed,]].] that|
|6.1.4 V2.1|destruction method • •|FCS_CKM.6.1/SCP-MNO]]. FCS_CKM.6.2/SCP-MNO Security Domains belonging to the TOE. In particular it defines: access control output data from these functions (|cryptographic key destruction method [assignment:] that meets the following: [assignment: FDP_ACC.1/ECASD and FDP_ACF.1/ECASD).|The TSF shall destroy longer needed, [assignment: other circumstances for key or keying material The TSF shall destroy cryptographic keys and keying material specified by FCS_CKM.6.1/SCP-MNO in accordance with a specified This package describes the specific requirements applicable to the Security Domains The rules under which the S.ISD-R can perform its functions (SFP in FDP_ACC.1/ISDR and FDP_ACF.1/ISDR), The rules under which the S.ISD-R can perform ECASD functions and obtain ECASD access control SFP|D.MNO_KEYS cryptographic key destruction list of standards]. in|when [selection: no ISD-R content Page 82 of 172|
||o o o •|FDP_ACC.1.1/ISDR • • • • • • Application Note 42: of [24].|FDP_ACC.1/ISDR Subset access control subjects: S.ISD-R objects: SO.ISD-P operations: Create and configure profile Store profile metadata Enable profile Disable profile Delete profile Perform a Memory reset FDP_ACF.1/ISDR Security attribute based access control|The TSF shall enforce the. This policy describes the rules to be applied to access Platform Management operations. It covers the access to operations by ISD-R required by sections 5.x|ISD-R content access control SFP|on|
|V2.1|o o o o o|FDP_ACF.1.1/ISDR objects: • • • • • • • FDP_ACF.1.2/ISDR • • •|The TSF shall enforce the objects based on the following: subjects: S.ISD-R attributes] operations: Create and configure profile Store profile metadata Enable profile Disable profile Delete profile Perform a Memory reset among controlled subjects and controlled objects is allowed: Enabling a S.ISD-P is authorized only if this S.ISD-P allows its disabling, and [Selection: Disabling a S.ISD-P is authorized only if|SO.ISD-P with security attributes “state” “PPR”, and [Selection “Reference Enterprise Rule” (SGP.22 v3.1 or higher), no additional. The TSF shall enforce the following rules to determine if an operation the corresponding S.ISD-P is in the state “DISABLED” and in case a currently enabled S.ISD-P has to be disabled, the PPR data of the Reference Enterprise Rule allows enabling S.ISD-P (SGP.22 v3.1 or higher), no additional conditions|ISD-R content access control SFP Authorized states:].|to : Page 83 of 172|

- **the corresponding S.ISD-P is in the state “ENABLED” and**
- **the corresponding S.ISD-P’s PPR data allows its disabling.**
o **Deleting a S.ISD-P is authorized only if**

- **the corresponding S.ISD-P is not in the state “ENABLED” and**
- **the corresponding S.ISD-P’s PPR data allows its deletion.**
o **Performing a S.ISD-P Memory reset is authorized regardless of the** **involved S.ISD-P’s state or PPR attribute**.

**FDP_ACF.1.3/ISDR** The TSF shall explicitly authorise access of subjects to objects based on the following additional rules: [assignment: *rules, based on security* *attributes, that explicitly authorise access of subjects toobjects*].

**FDP_ACF.1.4/ISDR** The TSF shall explicitly deny access of subjects to objects based on the following additional rules: [assignment: *rules, based on security attributes, that* *explicitly deny access of subjects to objects*].

### Application Note 43:

This policy describes the rules to be applied to access Platform Management or eUICC Management operations. It covers the access to the following operations by ISD-R required by sections 5.x of [24]:

- ES8+.ConfigureISDP (Create and configure profile)
- ES8+.StoreMetadata (Store profile metadata)
- ES10c.EnableProfile (Enable profile)
- ES10c.DisableProfile (Disable profile)
- ES10c.DeleteProfile (Delete profile)
- ES10c.eUICCMemoryReset (Perform a Memory reset)
- ES10b.LoadRpmPackage (Enable/Disable/Delete profile) (SGP.22 v3.1 or higher)
### Application Note 44:

The ST writer shall choose the selections related to Enterprise Rules in FDP_ACF.1.1/ISDR and FDP_ACF.1.2/ISDR if the TOE supports Enterprise Profiles.

### FDP_ACC.1/ECASD Subset access control

**FDP_ACC.1.1/ECASD** The TSF shall enforce the **ECASD access control SFP** on

o **subjects: S.ISD-R, S.ECASD** o **objects: data and attributes of ECASD,** o **operations:**

- **execution of a ECASD function**
- **access to output data of these functions,**
o ***[assignment: additional list of subjects, objects, and operations between*** ***subjects and objects covered by the SFP].***

V2.1 Page 84 of 172

### FDP_ACF.1/ECASD Security attribute based access control

**FDP_ACF.1.1/ECASD** The TSF shall enforce the **ECASD access control SFP** to objects based on the following:

o **subjects: S.ISD-R, with security attribute “AID”, S.ECASD** o **objects: data and attributes of ECASD** o **operations:**

- **execution of a ECASD function**
- **Verification of the off-card entities Certificates (SM-DP+,** **SM-DS), provided by an ISD-R, with the eSIM CA public key** **(D.PK.CI.ECDSA)**
- **Creation of an eUICC signature on material provided by an** **ISD-R**
- **access to output data of these functions**.
o **[assignment: *additional list of subjects and objects controlled under the*** ***indicated SFP, and for each, the SFP-relevant security attributes, or named groups of SFP-relevant security attributes*].**

**FDP_ACF.1.2/ECASD** The TSF shall enforce the following rules to determine if an operation among controlled subjects and controlled objects is allowed: o **Authorized users: only S.ISD-R, identified by its AID, shall be** **authorized to execute the following S.ECASD functions:**

- **Verification of a certificate CERT.DPauth.ECDSA,** **CERT.DPpb.ECDSA, or CERT.DSauth.ECDSA provided by an ISD-R, with the eSIM CA public key (D.PK.CI.ECDSA),**
- **Creation of an eUICC signature, using D.SK.EUICC.ECDSA, on** **material provided by an ISD-R**.
o **[assignment: *additional rules governing access among controlled*** ***subjects and controlled objects using controlled operations on controlled objects*].**

**FDP_ACF.1.3/ECASD** The TSF shall explicitly authorise access of subjects to objects based on the following additional rules: [assignment: *rules, based on security* *attributes, that explicitly authorise access of subjects to objects*]. **FDP_ACF.1.4/ECASD** The TSF shall explicitly deny access of subjects to objects based on the following additional rules: [assignment: *rules, based on security attributes,* *that explicitly deny access of subjects to objects*].

### 6.1.5 Platform Services

This package describes the specific requirements applicable to the Profile Rules Enforcer, Profile Package Interpreter and the Telecom Framework. In particular it defines:

- FDP_IFC.1/Platform_services and FDP_IFF.1/Platform_services: the measures taken to control the flow of information between the Security Domains and PRE, PPI or Telecom Framework;
V2.1 Page 85 of 172

- FPT_FLS.1/Platform_services: the measures to enforce a secure state in case of failures of PRE, PPI or Telecom Framework.
### FDP_IFC.1/Platform_services Subset information flow control

**FDP_IFC.1.1/Platform_services** The TSF shall enforce the **Platform services** **information flow control SFP** on o **users/subjects:**

- **S.ISD-R, S.ISD-P, U.MNO-SD**
- **Platform code (S.PRE, S.PPI,**
### S.TELECOM)

o **information:**

- **D.PROFILE_NAA_PARAMS**
- **D.PROFILE_RULES**
- **D.PLATFORM_RAT**
o **operations**:

- **installation of a profile**
- **PPR and RAT enforcement**
- **network authentication**.
- ***[selection: Reference Enterprise Rule enforcement (SGP.22 v3.1 or*** ***higher), no additional operations]***
### Application Note 45:

The ST writer shall choose the selections related to Enterprise Rules in FDP_IFC.1.1/Platform_services if the TOE supports Enterprise Profiles.

### FDP_IFF.1/Platform_services Simple security attributes

**FDP_IFF.1.1/Platform_services** The TSF shall enforce the **Platform services** **information flow control SFP** based on the following types of subject and information security attributes: o **users/subjects:**

- **S.ISD-R, S.ISD-P, U.MNO-SD, with security attribute**
**“application identifier (AID)”**

- **Platform code (S.PRE, S.PPI, S.TELECOM)**
o **information:**

- **D.PROFILE_NAA_PARAMS**
- **D.PROFILE_RULES**
- **D.PLATFORM_RAT**
o **operations:**

- **installation of a profile**
- **PPR and RAT enforcement**
- **network authentication**.
- ***[selection: Reference Enterprise Rule enforcement (SGP.22 v3.1 or*** ***higher), no additional operations]***
V2.1 Page 86 of 172

**FDP_IFF.1.2/Platform_services** The TSF shall permit an information flow between a controlled subject and controlled information via a controlled operation if the following rules hold: o **D.PROFILE_NAA_PARAMS shall be transmitted only:**

- **by U.MNO-SD to S.TELECOM in order to execute the network** **authentication function**
- **by S.ISD-R to S.PPI using the profile installation function**
o **D.PROFILE_RULES shall be transmitted only**

- **by S.ISD-R to S.PRE in order to execute the PPR enforcement function**
- ***[selection: by S.ISD-R to S.PRE in order to execute the Reference*** ***Enterprise Rule enforcement function (SGP.22 v3.1 or higher), no additional information flows]***
o **D.PLATFORM_RAT shall be transmitted only**

- **by S.ISD-R to S.PRE in order to execute the RAT enforcementfunction**.
**FDP_IFF.1.3/Platform_services** The TSF shall enforce the [assignment: *additional* *information flow control SFP rules*].

**FDP_IFF.1.4/Platform_services** The TSF shall explicitly authorise an information flow based on the following rules: [assignment: *rules, based on security attributes, that* *explicitly authorise information flows*].

**FDP_IFF.1.5/Platform_services** The TSF shall explicitly deny an information flow based on the following rules: [assignment: *rules, based on security attributes, that explicitly* *deny information flows*].

### Application Note 46:

This SFR aims to control which subject is able to transmit Profile Policy Rules, Enterprise Rules, Rules Authorisation Table or network authentication keys to the PRE, PPI, and Telecom Framework. Differences in implementation are allowed, since this PP requires demonstrable conformance. It is consequently possible for the ST writer to replace this SFR by another instance of FDP_IFF.1 as long as it addresses the control of information flow for these data. Examples of such adaptations could be due to cases such as:

- D.PROFILE_RULES transmitted from S.ISD-P to S.ISD-R, then from S.ISD-R to
S.PRE;
- D.PROFILE_NAA_PARAMS transmitted from U.MNO-SD to S.ISD-P, then by
S.ISD-P to S.TELECOM.
### Application Note 47:

The ST writer shall choose the selections related to Enterprise Rules in FDP_IFF.1.1/Platform_services and FDP_IFF.1.2/Platform_services if the TOE supports Enterprise Profiles.

### FPT_FLS.1/Platform_services Failure with preservation of secure state

**FPT_FLS.1.1/Platform_services** The TSF shall preserve a secure state when the

V2.1 Page 87 of 172

following types of failures occur: o **failure that lead to a potential security violation during the processing of** **a S.PRE, S.PPI or S.TELECOM API specific functions:**

- **Installation of a profile**
- **PPR and RAT enforcement**
- **Network authentication**
- ***[selection: Reference Enterprise Rule enforcement (SGP.22 v3.1 or*** ***higher), no additional functions]***
o ***[assignment: other type of failure].***

### Application Note 48:

### The ST writer shall include both:

- this FPT_FLS.1/Platform_services SFR, and
- the FPT_FLS.1 SFR required by the security objectives of [1]. The two SFRs may be merged into a single one, but the ST writer must make sure that the merged SFR includes the specific failure cases of this PP and those of [1].
### Application Note 49:

The ST writer shall choose the selections related to Enterprise Rules in FPT_FLS.1.1/Platform_services if the TOE supports Enterprise Profiles.

### 6.1.6 Security management

This package includes several supporting security functions:

- Random number generation (FCS_RNG.1)
- User data and TSF self-protection measures: o TOE emanation (FPT_EMS.1/Base) o protection from integrity errors (FDP_SDI.1/Base) o residual data protection (FDP_RIP.1/Base) o preservation of a secure state (FPT_FLS.1/Base)
- Security management measures: o Management of security attributes such as Platform d ata (FMT_MSA.1/PLATFORM_DATA), PPR and Enterprise Rules (FMT_MSA.1/RULES), (FMT_MSA.1/RAT) and keys (FMT_MSA.1/CERT_KEYS) with restrictive default values (FMT_MSA.3); o Management of roles and security functions (FMT_SMR.1 and FMT_SMF.1/Base).
### FCS_RNG.1 Random number generation

V2.1 Page 88 of 172

**FCS_RNG.1.1** The TSF shall provide a [selection: *deterministic, hybrid deterministic,* *physical, non-physical true, hybrid physical*] random number generator that implements: [assignment: *listofsecuritycapabilitiesoftheselected RNG class*].

**FCS_RNG.1.2** The TSF shall provide [***selection: bits, octets of bits, numbers*** ***[assignment: format of the numbers]***] that meet [assignment: *a defined quality* *metric of the selected RNG class*].

Refinement: The ST author is required to choose NTRG, *DRG.2, DRG.3, DRG.4, PTG.2, PTG.3*of the RNG classes as defined in AIS 20/31 [19].

### FPT_EMS.1/Base TOE Emanation of TSF and User data

- **FPT_EMS.1.1/Base** The TSF shall ensure that the TOE does not emit emissions over its attack surface in such amount that these emissions enable access to TSF data and user data as specified in <table>

|ID|Emission|Attack surface|TSF data|User data|
|---|---|---|---|---|
|1|[assignment: list of types of emissions]|Any|-|o D.SECRETS; o D.SK.EUICC.ECDSA and the secret keys which are part of the following keysets: o D.MNO_KEYS, o D.PROFILE_NAA_PARAMS.|

### Application Note 50:

The TOE shall prevent attacks against the secret data of the TOE where the attack is based on external observable physical phenomena of the TOE. Such attacks may be observable at the interfaces of the TOE or may originate from internal operation of the TOE or may originate from an attacker that varies the physical environment under which the TOE operates. The set of measurable physical phenomena is influenced by the technology employed to implement the TOE.

Examples of measurable phenomena are variations in the power consumption, the timing of transitions of internal states, electromagnetic radiation due to internal operation, radio emission. Due to the heterogeneous nature of the technologies that may cause such emanations, evaluation against state-of-the-art attacks applicable to the technologies employed by the TOE is assumed. Examples of such attacks are, but are not limited to, evaluation of TOE’s electromagnetic radiation, simple power analysis (SPA), differential power analysis (DPA), timing attacks, and so on.

### FDP_SDI.1/Base Stored data integrity monitoring

**FDP_SDI.1.1/Base** The TSF shall monitor user data stored in containers controlled by the TSF for **integrity errors** on all objects, based on the following attributes: **integrity-** **sensitive data**. *Refinement:*

V2.1 Page 89 of 172

The notion of integrity-sensitive data covers the assets of the Security Target TOE that require to be protected against unauthorized modification, including but not limited to the assets of this PP that require to be protected against unauthorized modification: o D.MNO_KEYS o Profile data

- D.PROFILE_NAA_PARAMS
- D.PROFILE_IDENTITY
- D.PROFILE_RULES
- D.PROFILE_USER_CODES
o Management data

- D.PLATFORM_DATA
- D.DEVICE_INFO
- D.PLATFORM_RAT
o Identity management data

- D.SK.EUICC.ECDSA
- D.CERT.EUICC.ECDSA
- D.PK.CI.ECDSA
- D.PK.EIM.ECDSA (SGP.32)
- D.EID
- D.SECRETS
- D.CERT.EUM.ECDSA
- D.CRLs if existing
### FDP_RIP.1/Base Subset residual information protection

**FDP_RIP.1.1/Base** The TSF shall ensure that any previous information content of a resource is made unavailable upon the <u>deallocation of the resource from and allocation</u> <u>of the resource to</u> the following objects: o **D.SECRETS;** o **D.SK.EUICC.ECDSA;** o **The secret keys which are part of the following keysets:**

- **D.MNO_KEYS,**
- **D.PROFILE_NAA_PARAMS**.
### FPT_FLS.1/Base Failure with preservation of secure state

**FPT_FLS.1.1/Base** The TSF shall preserve a secure state when the following types of failures occur: o **failure of creation of a new ISD-P by ISD-R** o **failure of installation of a profile by ISD-R**.

### FMT_MSA.1/PLATFORM_DATA Management of security attributes

**FMT_MSA.1.1/PLATFORM_DATA** The TSF shall enforce the **ISD-R content access** **control policy** to restrict the ability to <u>modify</u> the security attributes **the following** **parts of D.PLATFORM_DATA of:**

V2.1 Page 90 of 172

o **ISD-P state** to o **S.ISD-R**

### Application Note 51:

- *The following changes are possible:* o Modify ISD-P state
- from “INSTALLED” to “SELECTABLE” (during ISD-P creation)
- from “ENABLED” to “DISABLED” (during profile disabling)
o Modify ISD-P state

- from “DISABLED” to “ENABLED” (during profile enabling).
- In case part of the Platform functionality is performed by GlobalPlatform packages, the role of S.PRE may for instance be partly attributed to the OPEN.
### FMT_MSA.1/RULES Management of security attributes

**FMT_MSA.1.1/RULES** The TSF shall enforce the **Secure Channel protocol** **information flow control SFP**to restrict the ability to <u>change_default, query, modify</u> <u>and delete</u> the security attributes o **D.PROFILE_RULES** to o **S.ISD-Rfor change_default, via function “ES8+.ConfigureISDP”** o **S.ISD-R for query** o **S.ISD-P for modify, via function “ES6.UpdateMetadata”** o ***[selection:***

- ***S.ISD-R to modify, via function “ES10b.LoadRPMPackage*** ***(UpdateMetadataRequest)” (SGP.22 v3.1 or higher),***
- ***S.ISD-R to delete, via function “ES10c.DeleteProfile” (SGP.22),***
- ***S.ISD-R to delete, via function “ESep.Delete” (SGP.32)*** ***]***
### Application Note 52:

The ST writer must choose all options applicable to SGP.22 and/or all options applicable to SGP.32 depending on the technical specification implemented by the TOE.

### FMT_MSA.1/CERT_KEYS Management of security attributes

V2.1 Page 91 of 172

||to|o o o o o • • o Application Note 39:|FMT_MSA.1.1/CERT_KEYS restrict the ability to S.ISD-R for:|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile D.CERT.EUICC.ECDSA D.PK.CI.ECDSA D.CERT.EUM.ECDSA D.MNO_KEYS query D.PK.CI.ECDSA delete D.MNO_KEYS, via function (SGP.22), ESep.Delete (SGP.32)] no actor for other operations delete the profile and load another profile.|The TSF shall enforce the query and delete the security attributes. The modification of D.MNO_KEYS keysets is forbidden. To modify the keysets, one must|Non-confidential ECASD access control SFP to [selection: ES10c.DeleteProfile|
|---|---|---|---|---|---|---|
|||FMT_SMF.1.1/Base|functions: [assignment: FMT_SMR.1/Base Security roles|FMT_SMF.1/Base Specification of Management Functions|The TSF shall be capable of performing the following management list of management functions to be provided by the TSF|].|
|V2.1||FMT_SMR.1.1/Base o • • • • • o • • • • • • FMT_SMR.1.2/Base Application Note 53:|[Subjects: S.ISD-R S.ISD-P S.PPI S.PRE|External users: U.SM-DP+ U.MNO-SD U.MNO-OTA U.SM-DS selection: U.EIM (SGP.32)] S.ECASD S.TELECOM.|The TSF shall maintain the roles The TSF shall be able to associate users with roles. The roles defined here correspond to the users and subjects defined in Section 3.2.|Page 92 of 172|

### FMT_MSA.1/RAT Management of security attributes

**FMT_MSA.1.1/RAT** The TSF shall enforce the **Platform services information flow SFP** to restrict the ability to <u>query</u> the security attributes o **D.PLATFORM_RAT** o **D.PROFILE_NAA_PARAMS** o **D.PROFILE_RULES** to o **S.ISD-R for query** o **S.PRE for query**.

### FMT_MSA.3 Static attribute initialisation

**FMT_MSA.3.1** The TSF shall enforce the **Secure Channel Protocol information flow** **control SFP, ISD-R content access control SFP, ECASD access control SFP and** **Platform services information flow control SFP** to provide <u>restrictive</u> default values for security attributes that are used to enforce the SFP.

**FMT_MSA.3.2** The TSF shall allow the **no actor** to specify alternative initial values to override the default values when an object or information is created.

### 6.1.7 Mobile Network authentication

This package defines the requirements related to the authentication of the eUICC on MNO networks.

The TSF must implement cryptographic mechanisms for the authentication on the MNO network (FCS_COP.1/Mobile_network) and manage the keys securely (FCS_CKM.2/Mobile_network and FCS_CKM.6/Mobile_network).

### FCS_COP.1/Mobile_network Cryptographic operation

**FCS_COP.1.1/Mobile_network** The TSF shall perform **Network authentication** in accordance with a specified cryptographic algorithm **MILENAGE, Tuak,** ***[selection:[assignment: cryptographic algorithms], no other algorithm]*** and cryptographic key sizes **according to the corresponding standard** that meet the following: o **MILENAGE according to standard [20] with the following restrictions:**

- **Only use 128-bit AES as the kernel function. Do not support other** **choices**
- **Allow any value for the constant OP**
- **Allow any value for the constants C1-C5 and R1-R5, subject to the** **rules and recommendations in section 5.3 of the standard [20]**
o **Tuak according to [21] with the following restrictions:**

- **Allow any value of TOP**
- **Allow multiple iterations of Keccak**
- **Support 256-bit K as well as 128-bit**
- **Restrict supported sizes for RES, MAC, CK and IK to those currently**
V2.1 Page 93 of 172

**supported in 3GPP standards**. o ***[selection: [assignment: list of standards], no additional standards]***

### Application Note 54:

The ST writer must list the complete list of algorithms supported by the telecom framework of the TOE (for example Milenage, and so on).

The keys used by these algorithms are distributed within the profiles during provisioning (see FCS_CKM.2/Mobile_network) and must be securely deleted (FCS_CKM.6/Mobile_network).

### FCS_CKM.2/Mobile_network Cryptographic key distribution

**FCS_CKM.2.1/Mobile_network** The TSF shall distribute cryptographic keys in accordance with a specified cryptographic key distribution method [assignment: *cryptographic key distribution method*] that meets the following: [assignment: *list of* *standards*].

### Application Note 55:

The keys in this SFR are the Mobile Network authentication keys included in the asset

D.PROFILE_NAA_PARAMS. These keys are distributed as a part of the MNO profile during profile download.
### FCS_CKM.6/ Mobile_network Cryptographic key destruction

**FCS_CKM.6.1/ Mobile_network** The TSF shall destroy **MILENAGE keys, TUAK** **keys and *[selection: [assignment; keys of the cryptographic algorithms], no*** ***other keys of the cryptographic algorithm]]*** when ***[selection: no longer needed,*** ***[assignment: other circumstances for key or keying material destruction]]***. **FCS_CKM.6.2/ Mobile_network** The TSF shall destroy cryptographic keys and keying material specified by FCS_CKM.6.1/Mobile_network in accordance with a specified cryptographic key destruction method [assignment: *cryptographic key destruction* *method*] that meets the following: [assignment: *list of standards*].

### Application Note 40:

The selection of FCS_CKM.6.1/Mobile_network must be done in accordance with the NAA algorithms selected in FCS_COP.1/Mobile_network.

## 6.2 Security Assurance Rationale

The Security Assurance Requirements for the evaluation of the TOE are those taken from

- Evaluation Assurance Level 4 (EAL4)
and augmented by taking the following components:

- ALC_DVS.2 and AVA_VAN.5.
V2.1 Page 94 of 172

The assurance requirements are: **Class ADV: Development** Architectural design (ADV_ARC.1) Functional specification (ADV_FSP.4) Implementation representation (ADV_IMP.1) TOE design (ADV_TDS.3) **Class AGD: Guidance documents** Operational user guidance (AGD_OPE.1) Preparative user guidance (AGD_PRE.1) **Class ALC: Life-cycle support** CM capabilities (ALC_CMC.4) CM scope (ALC_CMS.4) Delivery (ALC_DEL.1) Development security (ALC_DVS.2) Life-cycle definition (ALC_LCD.1) Tools and techniques (ALC_TAT.1) Flaw reporting procedures (ALC_FLR.2) this is an optional assurance component **Class ASE: Security Target evaluation** Conformance claims (ASE_CCL.1) Extended components definition (ASE_ECD.1) ST introduction (ASE_INT.1) Security objectives (ASE_OBJ.2) Derived security requirements (ASE_REQ.2) Security problem definition (ASE_SPD.1) TOE summary specification (ASE_TSS.1) **Class ATE: Tests** Coverage (ATE_COV.2) Depth (ATE_DPT.1) Functional tests (ATE_FUN.1) Independent testing (ATE_IND.2) **Class AVA: Vulnerability assessment** Vulnerability analysis (AVA_VAN.5)

### 6.2.1 Refinements regarding Architectural design (ADV_ARC.1)

The following text reflects the requirements of the selected component ADV_ARC.1 and the refinement for the ADV_ARC.1.2C:

### ADV_ARC.1 Security architecture description

V2.1 Page 95 of 172

**ADV_ARC.1.1D** The developer shall design and implement the TOE so that the security features of the TSF cannot be bypassed.

**ADV_ARC.1.2D** The developer shall design and implement the TSF so that it is able to protect itself from tampering by untrusted active entities.

**ADV_ARC.1.3D** The developer shall provide a security architecture description of the TSF.

**ADV_ARC.1.1C** The security architecture description shall be at a level of detail commensurate with the description of the SFR-enforcing abstractions described in the TOE design document.

**ADV_ARC.1.2C** The security architecture description shall describe the security domains maintained by the TSF consistently with the SFRs. *Refinement:* In order to enforce the domain separation, the rules included in A.APPLICATIONS must be sufficient to maintain the security for all applications loaded on the eUICC containing the TOE.

**ADV_ARC.1.3C** The security architecture description shall describe how the TSF initialisation process is secure.

**ADV_ARC.1.4C** The security architecture description shall demonstrate that the TSF protects itself from tampering.

**ADV_ARC.1.5C** The security architecture description shall demonstrate that the TSF prevents bypass of the SFR-enforcing functionality.

**ADV_ARC.1.1E** The evaluator shall confirm that the information provided meets all requirements for content and presentation of evidence.

## 6.3 Security Requirements Rationale

### 6.3.1 Objectives

#### 6.3.1.1 Security objectives for the TOE

<u>Platform support functions</u>

**O.PRE-PPI** All SFRs related to Security Domains (FDP_ACC.1/* and FDP_ACF.1/*) cover this security objective by enforcing a Security Domain access control policy (rules and restrictions) that meets the card content management rules.
FDP_ACC.1/ISDR and FDP_ACF.1/ISDR enforce the rules under which the ISD-R can perform Platform Management functions (ISD-R content access control SFP).FMT_MSA.3 and FMT_MSA.1/PLATFORM_DATA restrict the state transitions that can apply to Platform data (ISD-P state) that are used as security attributes by other security policies of the TSF (ISD-R content access control SFP).

V2.1 Page 96 of 172

FDP_ACC.1/ECASD and FDP_ACF.1/ECASD enforce the rules under which the ISD- R can perform ECASD functions and obtain output data from these functions (ECASD content access control SFP). FMT_MSA.3 and FMT_MSA.1/CERT_KEYS specify the management of the security attributes used by the SFP.

The objective also requires a secure failure mode as described in FPT_FLS.1/Base. FCS_RNG.1 is required to support FDP_ACF.1/ECASD. NOTE: The memory reset is also described as a secure failure mode in FPT_FLS.1/Base.

**O.eUICC-DOMAIN-RIGHTS** The requirements FDP_ACC.1/ISDR, FDP_ACF.1/ISDR, FDP_ACC.1/ECASD, and FDP_ACF.1/ECASD ensure that ISD-R and ECASD functionality and content are only accessible to the corresponding authenticated user. FTP_ITC.1/SCP provide the corresponding secure channels to the authorized users. FCS_RNG.1 is required to support FDP_ACF.1/ECASD.
**O.SECURE-CHANNELS** All SFRs relative to the ES6 and ES8+ interfaces ((FTP_ITC.1/SCP, FPT_TDC.1/SCP, FDP_UCT.1/SCP, FDP_UIT.1/SCP, FDP_ITC.2/SCP, FCS_CKM.1/SCP-SM, FCS_CKM.6/SCP-SM, FCS_CKM.2/SCP- MNO and FCS_CKM.6/SCP-MNO) cover this security objective by enforcing Secure Channel Protocol information flow control SFP that ensures that transmitted commands and data are protected from unauthorized disclosure and modification. FDP_IFC.1/SCP and FDP_IFF.1/SCP enforce the information flow control policy for the transmission of commands to the ISD-R, ISD-P and MNO-SD. FMT_MSA.3 and FMT_MSA.1/RULES specify security attributes enabling to enforce PPRs and Reference Enterprise Rules (SGP.22 v3.1 or higher), and restrict modification and deletion operations on them. Identification and authentication SFRs (FIA_* except FIA_API.1) support this security objective by requiring authentication and identification from the distant SM-DP+ and MNO OTA Platform in order to establish these secure channels. FMT_SMF.1/Base and FMT_SMR.1/Base support these SFRs by providing management of roles and management of functions.
**O.INTERNAL-SECURE-CHANNELS** FPT_EMS.1/Base ensures that secret data stored or transmitted within the TOE shall not be disclosed in cases of side channel attacks. This includes in particular the shared secrets transmitted between ECASD and ISD- R/ISD-P. FDP_SDI.1/Base ensures that the shared secret cannot be modified during this transmission. FDP_RIP.1/Base ensures that the shared secret cannot be recovered from deallocated resources. <u>eUICC proof of identity</u>
**O.PROOF_OF_IDENTITY** This objective is covered by the extended requirement FIA_API.1.
V2.1 Page 97 of 172

|Platform services O.OPERATE security of the TOE. O.API FDP_IFC.1/Platform_services, FMT_MSA.1/RAT, Data protection|FPT_FLS.1/Platform_services requires that failures do not impact on the FDP_IFF.1/Platform_services, FMT_SMR.1/Base and FMT_SMF.1/Base state the policy for controlling the access to TOE services and resources by the Application Layer. Atomicity is provided by the FPT_FLS.1/Platform_services requirement.|FMT_MSA.3,|
|---|---|---|
|O.DATA-CONFIDENTIALITY address the isolation between Security Domains. not be disclosed in cases of side channel attacks. FCS_COP.1/Mobile_network, O.DATA-INTEGRITY address the isolation between Security Domains. operation). Connectivity|FDP_UCT.1/SCP addresses the reception of data from off- card actors, while the access control SFRs (FDP_ACC.1/ISDR, FDP_ACC.1/ECASD) FPT_EMS.1/Base ensures that secret data stored or transmitted within the TOE shall FDP_RIP.1/Base ensures that no residual confidential data is available. FCS_CKM.2/Mobile_network, and FCS_CKM.6/Mobile_network address the cryptographic algorithms present in the Telecom Framework, the distribution and the destruction of associated keys. FDP_UIT.1/SCP addresses the reception of data from off-card actors, while the access control SFRs (FDP_ACC.1/ISDR, FDP_ACC.1/ECASD) FDP_SDI.1/Base specifies the Profile data that is monitored in case of an integrity breach (for example modification of the received profile during the installation||
|O.ALGORITHMS The 6.3.2|algorithms are defined in FCS_COP.1/Mobile_network. FCS_CKM.2/Mobile_network describes how the keys are distributed within the MNO profiles, and FCS_CKM.6/Mobile_network describes the destruction of the keys. Rationale tables of Security Objectives and SFRs||
|Security Objectives|Security Functional Requirements|Rationale|
|O.PRE-PPI|FMT_MSA.3, FMT_MSA.1/PLATFORM_DATA, FMT_MSA.1/CERT_KEYS, FCS_RNG.1, FPT_FLS.1 /Base, FDP_ACC.1/ISDR, FDP_ACF.1/ISDR, FDP_ACC.1/ECASD, FDP_ACF.1/ECASD|Section 6.3.1|
|O.eUICC-DOMAIN- RIGHTS|FDP_ACC.1/ISDR, FDP_ACF.1/ISDR, FDP_ACC.1/ECASD, FDP_ACF.1/ECASD, FTP_ITC.1/SCP, FCS_RNG.1|Section 6.3.1|

V2.1 Page 98 of 172

|O.SECURE-CHANNELS|FTP_ITC.1/SCP, FPT_TDC.1/SCP, FDP_UCT.1/SCP, FDP_UIT.1/SCP, FDP_ITC.2/SCP, FCS_CKM.1/SCP-SM, FCS_CKM.2/SCP-MNO, FCS_CKM.6/SCP- SM, FCS_CKM.6/SCP-MNO, FIA_UID.1/EXT, FIA_UAU.4/EXT, FIA_ATD.1/Base, FMT_MSA.1/RULES, FMT_MSA.3, FDP_IFC.1/SCP, FDP_IFF.1/SCP, FIA_UID.1/MNO-SD, FIA_USB.1/MNO-SD, FIA_USB.1/EXT, FMT_SMF.1 /Base, FMT_SMR.1 /Base, FIA_UAU.1/EXT|Section 6.3.1|
|---|---|---|
|O.INTERNAL- SECURE- CHANNELS|FDP_RIP.1/Base, FDP_SDI.1/Base, FPT_EMS.1 /Base|Section 6.3.1|
|O.PROOF_OF_IDENTITY|FIA_API.1|Section 6.3.1|
|O.OPERATE|FPT_FLS.1/Platform_services|Section 6.3.1|
|O.API|FDP_IFC.1/Platform_services, FDP_IFF.1/Platform_services, FPT_FLS.1/Platform_services, FMT_SMR.1 /Base, FMT_SMF.1 /Base, FMT_MSA.3, FMT_MSA.1/RAT|Section 6.3.1|
|O.DATA- CONFIDENTIALIT Y|FDP_RIP.1/Base, FDP_UCT.1/SCP, FDP_ACC.1/ISDR, FDP_ACC.1/ECASD, FCS_COP.1/Mobile_network, FCS_CKM.6/Mobile_network, FCS_CKM.2/Mobile_network, FPT_EMS.1/Base|Section 6.3.1|
|O.DATA-INTEGRITY|FDP_UIT.1/SCP, FDP_ACC.1/ISDR, FDP_ACC.1/ECASD, FDP_SDI.1 /Base|Section 6.3.1|
|O.ALGORITHMS|FCS_COP.1/Mobile_network, FCS_CKM.6/Mobile_networ k, FCS_CKM.2/Mobile_netwo rk|Section 6.3.1|

**Table 8 Security Objectives and SFRs – Coverage**

**Table 9 Void**

### 6.3.3 Dependencies

#### 6.3.3.1 SFR Dependencies

**Rationale for the exclusion of Dependencies**

### The dependency FCS_CKM.2 or FCS_COP.1 of FCS_CKM.1/SCP-SM may be

**discarded.** The dependency to FCS_COP.1 may be discarded if the TOE uses the cryptographic libraries provided by its underlying Platform. Otherwise, the ST MUST implement FCS_COP.1 to satisfy this dependency.

### Requirements CC Dependencies Satisfied Dependencies

V2.1 Page 99 of 172

|FIA_UID.1/EXT|No Dependencies||
|---|---|---|
|FIA_UAU.1/EXT|(FIA_UID.1)|FIA_UID.1/EXT|
|FIA_USB.1/EXT|(FIA_ATD.1)|FIA_ATD.1 /Base|
|FIA_UAU.4/EXT|No Dependencies||
|FIA_UID.1/MNO-SD|No Dependencies||
|FIA_USB.1/MNO-SD|(FIA_ATD.1)|FIA_ATD.1 /Base|
|FIA_ATD.1 /Base|No Dependencies||
|FIA_API.1|No Dependencies||
|FDP_IFC.1/SCP|(FDP_IFF.1)|FDP_IFF.1/SCP|
|FDP_IFF.1/SCP|(FDP_IFC.1) and (FMT_MSA.3)|FDP_IFC.1/SCP, FMT_MSA.3|
|FTP_ITC.1/SCP|No Dependencies||
|FDP_ITC.2/SCP|(FDP_ACC.1 or FDP_IFC.1) and (FPT_TDC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/SCP, FTP_ITC.1/SCP, FPT_TDC.1/SCP|
|FPT_TDC.1/SCP|No Dependencies||
|FDP_UCT.1/SCP|(FDP_ACC.1 or FDP_IFC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/SCP, FTP_ITC.1/SCP|
|FDP_UIT.1/SCP|(FDP_ACC.1 or FDP_IFC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/SCP, FTP_ITC.1/SCP|
|FCS_CKM.1/SCP-SM|(FCS_CKM.2 or FCS_CKM.5 or FCS_COP.1) and (FCS_RBG.1 or FCS_RNG.1) and (FCS_CKM.6)|FCS_COP.1 {Either by composition or claim in ST} FCS_CKM.6/SCP-SM FCS_RNG.1|
|FCS_CKM.2/SCP-MNO|(FDP_ITC.1 or FDP_ITC.2 or FCS_CKM.1 or FCS_CKM.5)|FDP_ITC.2/SCP,|

V2.1 Page 100 of 172

|FCS_CKM.6/SCP-SM|(FCS_CKM.1 or FDP_ITC.1 or FDP_ITC.2) or FCS_CKM.5)|FDP_ITC.2/SCP|
|---|---|---|
|FCS_CKM.6/SCP-MNO|(FCS_CKM.1 or FDP_ITC.1 or FDP_ITC.2) or FCS_CKM.5)|FDP_ITC.2/SCP|
|FDP_ACC.1/ISDR|(FDP_ACF.1)|FDP_ACF.1/ISDR|
|FDP_ACF.1/ISDR|(FDP_ACC.1) and (FMT_MSA.3)|FDP_ACC.1/ISDR, FMT_MSA.3|
|FDP_ACC.1/ECASD|(FDP_ACF.1)|FDP_ACF.1/ECASD|
|FDP_ACF.1/ECASD|(FDP_ACC.1) and (FMT_MSA.3)|FDP_ACC.1/ECASD, FMT_MSA.3|
|FDP_IFC.1/Platform_services|(FDP_IFF.1)|FDP_IFF.1/Platform_services|
|FDP_IFF.1/Platform_services|(FDP_IFC.1) and (FMT_MSA.3)|FDP_IFC.1/Platform_services, FMT_MSA.3|
|FPT_FLS.1/Platform_services|No Dependencies||
|FCS_RNG.1|No Dependencies||
|FPT_EMS.1 /Base|No Dependencies||
|FDP_SDI.1 /Base|No Dependencies||
|FDP_RIP.1 /Base|No Dependencies||
|FPT_FLS.1 /Base|No Dependencies||
|FMT_MSA.1/PLATFORM_DATA|(FDP_ACC.1 or FDP_IFC.1) and (FMT_SMF.1) and (FMT_SMR.1)|FDP_ACC.1/ISDR, FMT_SMF.1 /Base, FMT_SMR.1 /Base|
|FMT_MSA.1/RULES|(FDP_ACC.1 or FDP_IFC.1) and (FMT_SMF.1) and (FMT_SMR.1)|FDP_IFC.1/SCP, FMT_SMF.1 /Base, FMT_SMR.1 /Base|
|FMT_MSA.1/CERT_KEYS|(FDP_ACC.1 or FDP_IFC.1) and (FMT_SMF.1) and (FMT_SMR.1)|FDP_ACC.1/ECASD, FMT_SMF.1 /Base, FMT_SMR.1 /Base|
|FMT_SMF.1 /Base|No Dependencies||
|FMT_SMR.1 /Base|(FIA_UID.1)|FIA_UID.1/EXT, FIA_UID.1/MNO-SD|

V2.1 Page 101 of 172

|FMT_MSA.1/RAT|(FDP_ACC.1 or FDP_IFC.1) and (FMT_SMF.1) and (FMT_SMR.1)|FDP_IFC.1/Platform_services, FMT_SMF.1 /Base, FMT_SMR.1 /Base|
|---|---|---|
|FMT_MSA.3|(FMT_MSA.1) and (FMT_SMR.1)|FMT_MSA.1/PLATFORM_DATA, FMT_MSA.1/RULES, FMT_MSA.1/CERT_KEYS, FMT_SMR.1/Base, FMT_MSA.1/RAT|
|FCS_COP.1/Mobile_network|(FDP_ITC.1 or FDP_ITC.2 or FCS_CKM.1 or FCS_CKM.5) and FCS_CKM.6|FDP_ITC.2/SCP FCS_CKM.6/Mobile_network|
|FCS_CKM.2/Mobile_network|(FDP_ITC.1 or FDP_ITC.2 or FCS_CKM.1 or FCS_CKM.5)|FDP_ITC.2/SCP|
|FCS_CKM.6/Mobile_network|(FCS_CKM.1 or FDP_ITC.1 or FDP_ITC.2) or FCS_CKM.5)|FDP_ITC.2/SCP|

**Table 10 SFRs Dependencies**

#### 6.3.3.2 SARs Dependencies Requirements CC Dependencies Satisfied Dependencies

ADV_ARC.1 (ADV_FSP.1) and (ADV_TDS.1) ADV_FSP.4, ADV_TDS.3 ADV_FSP.4 (ADV_TDS.1) ADV_TDS.3 ADV_IMP.1 (ADV_TDS.3) and (ALC_TAT.1) ADV_TDS.3, ALC_TAT.1 ADV_TDS.3 (ADV_FSP.4) ADV_FSP.4 AGD_OPE.1 (ADV_FSP.1) ADV_FSP.4 AGD_PRE.1 No Dependencies ALC_CMC.4 (ALC_CMS.1) and (ALC_DVS.1) ALC_CMS.4, and (ALC_LCD.1) ALC_DVS.2, ALC_LCD.1 ALC_CMS.4 No Dependencies

V2.1 Page 102 of 172

|ALC_DEL.1|No Dependencies||
|---|---|---|
|ALC_DVS.2|No Dependencies||
|ALC_LCD.1|No Dependencies||
|ALC_TAT.1|(ADV_IMP.1)|ADV_IMP.1|
|ASE_CCL.1|(ASE_ECD.1) and (ASE_INT.1) and (ASE_REQ.1)|ASE_ECD.1, ASE_INT.1, ASE_REQ.2|
|ASE_ECD.1|No Dependencies||
|ASE_INT.1|No Dependencies||
|ASE_OBJ.2|(ASE_SPD.1)|ASE_SPD.1|
|ASE_REQ.2|(ASE_ECD.1) and (ASE_OBJ.2)|ASE_ECD.1, ASE_OBJ.2|
|ASE_SPD.1|No Dependencies||
|ASE_TSS.1|(ADV_FSP.1) and (ASE_INT.1) and (ASE_REQ.1)|ADV_FSP.4, ASE_INT.1, ASE_REQ.2|
|ATE_COV.2|(ADV_FSP.2) and (ATE_FUN.1)|ADV_FSP.4, ATE_FUN.1|
|ATE_DPT.1|(ADV_ARC.1) and (ADV_TDS.2) and (ATE_FUN.1)|ADV_ARC.1, ADV_TDS.3, ATE_FUN.1|
|ATE_FUN.1|(ATE_COV.1)|ATE_COV.2|
|ATE_IND.2|(ADV_FSP.2) and (AGD_OPE.1) and (AGD_PRE.1) and (ATE_COV.1) and (ATE_FUN.1)|ADV_FSP.4, AGD_OPE.1, AGD_PRE.1, ATE_COV.2, ATE_FUN.1|
|AVA_VAN.5 Optional Security Assurance Requirements|(ADV_ARC.1) and (ADV_FSP.4) and (ADV_IMP.1) and (ADV_TDS.3) and (AGD_OPE.1) and (AGD_PRE.1) and (ATE_DPT.1)|ADV_ARC.1, ADV_FSP.4, ADV_IMP.1, ADV_TDS.3, AGD_OPE.1, AGD_PRE.1, ATE_DPT.1|
|ALC_FLR.2|No Dependencies||

**Table 11 SARs Dependencies**

### 6.3.4 Rationale for the Security Assurance Requirements

EAL4 is required for this type of TOE and product since it is intended to defend against sophisticated attacks. This evaluation assurance level allows a developer to gain maximum assurance from positive security engineering based on good practices. EAL4 represents the highest practical level of assurance expected for a commercial grade product. In order to provide a meaningful level of assurance that the TOE and its embedding product provide an adequate level of defense against such attacks: the evaluators should have access to the low level design and source code. The lowest for which such access is required is EAL4.

V2.1 Page 103 of 172

#### 6.3.4.1 ALC_DVS.2 Sufficiency of security measures

Development security is concerned with physical, procedural, personnel and other technical measures that may be used in the development environment to protect the TOE and the embedding product. The standard ALC_DVS.1 requirement mandated by EAL4 is not enough. Due to the nature of the TOE and embedding product, it is necessary to justify the sufficiency of these procedures to protect their confidentiality and integrity. ALC_DVS.2 has no dependencies.

#### 6.3.4.2 AVA_VAN.5 Advanced methodical vulnerability analysis

The TOE is intended to operate in hostile environments. AVA_VAN.5 “Advanced methodical vulnerability analysis” is considered as the expected level for Java Card technology-based products hosting sensitive applications. AVA_VAN.5 has dependencies on ADV_ARC.1, ADV_FSP.1, ADV_TDS.3, ADV_IMP.1, AGD_PRE.1 and AGD_OPE.1. All of them are satisfied by EAL4.

#### 6.3.4.3 Optional ALC_FLR.2 Flaw Reporting Procedure

Due to the nature of the TOE, it is necessary to provide flaw reporting procedures to track all reported security flaws in each release of the TOE. ALC_FLR.2 requires that the developer is able to act appropriately upon security flaw reports from TOE users, and to know to whom to send corrective fixes, TOE users need to understand how to submit security flaw reports to the developer. Flaw remediation guidance from the developer to the TOE user is necessary to ensure that TOE users are aware of this important information.

# 7 LPAe PP-Module

## 7.1 Introduction

### 7.1.1 PP-Module Identification

**Title**: LPAe Module for eUICC for Consumer Devices Protection Profile **Base-PP**: eUICC for Consumer and IoT Devices Protection Profile v2.1 **Author**: GSMA **Editor**: GSMA **Reference:** SGP.25.LPAe **Version**: 2.1 **CC Version**: CC:2022 release 1 **Assurance Level**: EAL4 augmented with ALC_DVS.2 and AVA_VAN.5 **General Status**: Complete

**Keywords**: eUICC, Consumer Devices, Remote SIM Provisioning

V2.1 Page 104 of 172

### 7.1.2 Base-PP

The base Protection Profile for this PP-module is *eUICC for Consumer and IoT Devices* *Protection Profile v2.1* described in the sections 1–6 of this document.

### 7.1.3 TOE Overview

The scope of this PP-Module is to describe the security functionality for the*embedded Local Profile* *Assistant (LPAe)*which manages the Profile Download and the end-user interface. LPAe is part of the Application Layer.

**Figure 17 Scope of the TOE**

*LPAe* <u>Application Layer</u>LPAe is a unit of the Application layer. It has the same functions as the (optional) non-TOE on-device unit LPAd. In particular, it provides the LPDe (local profile download), LDSe (local discovery service), and LUIe (local user interface) features. The technical implementation of LPAe is up to the EUM. For example, the LPAe may be a feature of the ISD-R. The LPAe can use the eUICC Rules Authorisation Table (RAT) to determine whether or not a Profile containing Profile Policy Rules (PPRs) is authorised to be installed on the eUICC.

#### 7.1.3.1 TOE type and TOE major security features

The TOE type of this PP-Module is software. This PP-Module only includes the brick showed (in blue) on the figure hereafter.

#### 7.1.3.2 TOE life-cycle

The LPAe software unit is added at Phase C of the eUICC life-cycle (see Section 1.2.3.1).

V2.1 Page 105 of 172

#### 7.1.3.3 Non-TOE HW/SW/FW Available to the TOE

<u>TOE interfaces</u>

R

**Figure 18 TOE interfaces**

As shown on Figure 17, the TOE (shown in blue) has the following interfaces (shown in red):

- With the provisioning infrastructure, consisting in SM-DS and SM-DP+ (identified ES11 and ES9+ in [24]), as well as the End User interface (ESeu).
### <u>Description of Non-TOE HW/FW/SW and systems</u>

This PP module inherits all of the non-TOE components of the Base-PP (see Section

1.2.4.2), i.e., the following components: IC, LPAd, ES, Runtime Environment, Device, MNO-SD and applications, a Remote provisioning infrastructure. In addition to the above inherited components, this PP module also interacts with the non-TOE system *LPAe remote provisioning infrastructure*, described in the next subsection. *LPAe remote provisioning infrastructure* The following figure describes the communication channels of the architecture when the LPA is located in the eUICC.
V2.1 Page 106 of 172

ES2+ **Operator**

ES12 ESent ES9+ ESop ES15 ES6 ES8+ **Enterprise** ESci ES11

**Device** **User** ESeu **LPAe** ESci

ESeum

**Existing** **Role** **New** **Role** **Enhanced** **Role** with references to SGP.02 Existing interface in SGP.02 Enhanced interface compared to SGP.02 New interface compared to SGP02 Production interfaces (out of scope) End User interfaces (out of scope) Interface tunneled within other interfaces

**Figure 19 Remote SIM Provisioning System, LPA in the eUICC**

The TOE communicates with remote servers of:

- SM-DS, which provides mechanisms for discovery of SM-DP+s;
- SM-DP+, which provides Platform and Profile management commands as well as Profiles.
The TOE shall require the use of secure channels for these interfaces. The keys and certificates required for these operations on the TOE are exchanged/generated during operational use of the TOE. Identities (in terms of certificates) rely on a root of trust called the eSIM CA, whose public key is stored pre-issuance on the eUICC. The remote servers and, if any, the Devices (such a HSM) from which the keys are obtained are referred as Trusted IT products.

### 7.1.4 Summary of the security problem

#### 7.1.4.1 High-level view of threats

The threats considered in this PP-Module correspond to the high-level scenarios

V2.1 Page 107 of 172

described hereafter. <u>“First-level” threats: Unauthorised Platform Management</u> These first-level threats arise when the secure links to the LPAe are compromised:

- An attacker alters or eavesdrops the transmission between eUICC and SM-DP+ (link ES9+), in order to compromise the platform management process.
- An attacker alters or eavesdrops the transmission between eUICC and SM-DS (link ES11), in order to compromise the discovery process.
- An attacker alters or eavesdrops the transmission between eUICC and the user (ESeu), in order to.
- An on-card application: o modifies or discloses LPAe data; o executes or modifies operations from LPAe.
### <u>“Second-level” threats</u>

*Logical attacks* An on-card malicious application bypasses the platform security measures by logical means, in order to disclose or modify sensitive data when they are processed by the Platform. An example of such a threat would consist of using buffer overflows to access confidential data manipulated by native libraries. This threat also includes cases of unauthorized code execution by applications. *Physical attacks*

The attacker discloses or modifies the design of the LPAe, its sensitive data or application code by physical (as opposed to logical) tampering means. This threat includes environmental stress, IC failure analysis, electrical probing, unexpected tearing, and side channels. That also includes the modification of the TOE runtime execution through alteration of the intended execution order of (set of) instructions through physical tampering techniques.

## 7.2 Consistency Rationale

The TOE of this PP-Module consists of a new element in the Application Layer, LPAe (Figure 7). No Base-PP TOE component is changed by this PP-Module. The TOE-external interfaces of this PP-Module are the two interfaces, ES9+ and ES11, which do not exist in the Base-PP (Figure 17). No Base-PP interface is changed by this PP-Module.

Also, the life-cycle of the Base-PP TOE is not changed by this PP-Module. The union of the Security Problem Definition of this PP-Module (Section 7.4) and the Security Problem Definition of the Base-PP (Section 3) does not lead to a contradiction:

- This PP-Module only adds new assets to the existing assets of the Base-PP;
- This PP-Module only adds a new subject (S.LPAe) to the existing ones of the Base-PP;
- This PP-Module only adds one new assumption (A.ACTORS-LPAe) to the
V2.1 Page 108 of 172

existing assumptions of the Base-PP, and the new assumption is disjoint from the Base-PP assumption A.ACTORS because it only refers to the user U.SM-DS that does not exists in the Base-PP;

- This PP-Module only adds new threats to the existing threats of the Base-PP. Moreover, the new threats exclusively threaten the PP-Module assets, they do not refer to assets of the Base-PP.
- This PP-Module does not interact with assets defined in the Base-PP or vice versa.
The union of the Security Objectives of this PP-Module (Section 7.5) and the Security Objectives of the Base-PP (Section 4) does not lead to a contradiction:

- As it can be seen from the coverage table, Table 12, all Objectives from the PP- Module only cover the proper Threats of the PP-Module, and not the Threats of the Base-PP.
- The PP-Module Objectives only concern assets, subjects, and interfaces (ES9+, ES11) which are proper to the PP-Module, that is, they do not exist in the Base- PP.
Note that some Threats of the PP-Module are also covered by security objectives for the enviroment which already exist in the Base-PP, as can be seen from Table 12. The union of the SFRs for this PP-Module (Section 7.7) and the SFRs for the Base-PP (Section

6) do not lead to a contradiction:
- This PP-Module only defines a new SFP (LPAe information flow control), for the interfaces that do not exist in the Base-PP (ES9+, ES11).
- Although there are some PP-Module Objectives that also need Base-PP SFRs to be covered (Table 17), the PP-Module SFRs only cover PP-Module Objectives,
i.e. PP-Module SFRs are separate refinements of SFRs and do not override Base-PP SFRs.
- Moreover, Base-PP SFRs do not depend on PP-Module SFRs, as it can be seen from Table 10.
There are no new SARs stated for this PP-Module, since the Base-PP SARs suffice to cover all SFRs.

## 7.3 Conformance Claims

This Protection Profile module is conformant to Common Criteria 2022 release 1.

This Protection Profile is conformant to: -CC Part 1 [37], -CC Part 2 [38] (conformant), -CC Part 3 [39] (conformant), -CC Part 5 [40].

The assurance requirement of this Protection Profile module is EAL4 augmented.

V2.1 Page 109 of 172

Augmentation results from the selection of: -ALC_DVS.2 Sufficiency of security measures, -AVA_VAN.5 Advanced methodical vulnerability analysis,

The following assurance requirement augmentation is optional but suggested: - ALC_FLR.2 Flaw Reporting Procedures. ADV_ARC is refined to add a particular set of verifications on top of the existing requirement. This PP does not claim conformance to any other PP.

### 7.3.1 Conformance Claims to this PP

This Protection Profile module requires demonstrable conformance (as defined in [37]) of any ST or PP claiming conformance to this PP.

## 7.4 Security Problem Definition

### 7.4.1 Assets

Assets are security-relevant elements to be directly protected by the TOE. They are divided into two groups. The first one contains the data created by and for the user (User data) and the second one includes the data created by and for the TOE (TSF data). For each asset it is specified the kind of risks they run.

Note that, while assets listed in the underlying Runtime Environment are not included in this Protection Profile, the ST writer shall still take into account every asset of [1].

#### 7.4.1.1 User data

User data of the LPAe module includes:

- the codes that the user may enter for profile
download (D.LPAe_PROFILE_USER_CODES);

- the profile metadata that is display to the user at the user interface for confirming a platform management action (D.LPAe_PROFILE_DISPLAYED_METADATA). <u>Profile data</u>
### D.LPAe_PROFILE_USER_CODES

This asset consists of: o the optional Activation Code that End User may use to initiate Profile Download and Installation via the Local User Interface (LUIe); o the optional Confirmation Code that End User may use to confirm Profile Download and Installation via the Local User Interface (LUIe).

### D.LPAe_PROFILE_DISPLAYED_METADATA

A copy of the part of Profile Metadata that is displayed by the Local User Interface(LUIe) to the End User for confirmation/information when performing profile management actions. This asset includes in particular the profile class ('operational', 'provisioning', or 'test'), the Profile Policy Rules (PPR), and the profile state ('disabled'

V2.1 Page 110 of 172

or 'enabled'). To be protected against unauthorised modification.

#### 7.4.1.2 TSF data

The TSF data includes:

- TSF code of the LPAe, ensuring the protection of Profile data. <u>TSF Code</u>
### D.LPAe_TSF_CODE

LPAe code is an assets that has to be protected from unauthorized disclosure and modification. Knowledge of this code may allow bypassing the TSF. This concerns logical attacks at runtime in order to gain a read access to executable code, typically by executing an application that tries to read the memory area where a piece of code is stored. *Application Note 56:* o this does not include applications within the MNO-SD, which are part of the user data (Profile applications); o the notion of unauthorized disclosure and modification is the same as used in [1].

<u>Management data</u>

### D.LPAe_DEVICE_INFO

This asset includes the security-sensitive elements of Device Information data, such as the device type allocation code (TAC) or the device capabilities (ex. support for updating of certificate revocation lists (CRLs)), that is provided to the eUICC by the LPAe. To be protected from unauthorized modification.

<u>Keys</u>

### D.LPAe_KEYS

This asset contains the secret keys (corresponding to the asset D.SECRETS of Base-PP) used by the LPAe to perform platform management functions: o session keys for the TLS connection (version 1.2 or greater) of LPDe to SM- DP+ along the interface ES9+; o session keys for the TLS connection (version 1.2 or greater) of LDSe to SM- DS along the interface ES11. All of these assets are to be protected from unauthorised disclosure and modification.

### 7.4.2 Users / Subjects

This section distinguishes between:

- users, which are entities external to the TOE that may access its services or interfaces;
- subjects, which are specific parts of the TOE performing specific operations. The
V2.1 Page 111 of 172

subjects are subparts of the asset D.TSF_CODE.

All users and subjects are roles for the remainder of this PP.

#### 7.4.2.1 Users U.SM-DP+, U.SM-DS

### As defied in section 3.2.1.

#### 7.4.2.2 Subjects S.LPAe

The LPAe is a functional element within the TOE that provides the LPDe, LDSe and LUIe features.

### 7.4.3 Threats

#### 7.4.3.1 Unauthorized platform management T.PLATFORM-MNG-INTERCEPTION-LPDe

An attacker alters or eavesdrops the transmission between the SM-DP+ and the LPDe on interface ES9+, in order to compromise the platform management process: o namely, the delivery and the binding of a Profile Package for the eUICC; o or, delivery of Notifications. NOTE: the attacker may be an on-card application intercepting transmissions to the LPDe, or an off-card actor intercepting OTA transmissions or interface between the eUICC and the Device. Directly threatened assets: D.LPAe_KEYS, D.LPAe_PROFILE_*.

**T.PLATFORM-MNG-INTERCEPTION-LDSe** An attacker alters or eavesdrops the transmission between the SM-DS and the LDSe on interface ES11, in order to compromise the discovery process: o namely, the Event retrieval process between the LPAe and an SM-DS (Alternative SM-DS or Root SM-DS). NOTE: the attacker may be an on-card application intercepting transmissions to the LDSe, or an off-card actor intercepting OTA transmissions or interface between the eUICC and the Device. Directly threatened assets: D.LPAe_KEYS.
### T.UNAUTHORIZED-PLATFORM-MNG-LPAe

An on-card application: o modifies or discloses LPAe data; o executes or modifies operations from LPAe. In particular, the following cases could happen: o the Profile Metadata displayed at the LUIe to End User during enabling or disabling a profile could be compromised; o the Activation Code or the Confirmation Code could be disclosed or modified while being entered at LUIe by End User; o the Device Information could be modified before being sent to the eUICC

V2.1 Page 112 of 172

causing:

- a failure of the eligibility check for a profile, or
- a downgrade of security parameters, such as indicating that the device does not support certificate revocation lists (CRLs).
Such a threat typically includes for example: o direct access to fields or methods of the Java objects o exploitation of the APDU buffer and global byte array Directly threatens the assets: D.LPAe_TSF_CODE, D.LPAe_PROFILE_*.

### T.PROFILE-MNG-ELIGIBILITY-LPAe

An attacker alters the Device Information when provided from the LPAe to the eUICC, in order to compromise the eligibility of the eUICC, for example: o obtain an unauthorized profile by modifying the Device Info. NOTE: the attacker may be an on-card application intercepting transmissions to the security domains. Directly threatens the assets: D.LPAe_TSF_CODE, D.LPAe_DEVICE_INFO.

#### 7.4.3.2 Second level threats T.LOGICAL-ATTACK-LPAe

An on-card malicious application bypasses the Platform security measures by logical means, in order to disclose or modify sensitive data when they are processed by the LPAe. An example of such a threat would consist of using buffer overflows to access confidential data manipulated by native libraries. This threat also includes cases of unauthorized code execution by applications. Directly threatens the asset: D.LPAe_*.

### T.PHYSICAL-ATTACK-LPAe

An off-card actor discloses or modifies the design of the LPAe, its sensitive data or application code by physical (as opposed to logical) tampering means. This threat includes environmental stress, IC failure analysis, electrical probing, unexpected tearing, and side channels. That also includes the modification of the TOE runtime execution through alteration of the intended execution order of (set of) instructions through physical tampering techniques. The off-card actor has high attack potential. The off-card actor may be any actor using the external interfaces of the eUICC, whether they are intended to be used or not. Directly threatens the assets: D.LPAe_*.

### 7.4.4 Assumptions A.ACTORS-LPAe

SM-DP+ and SM-DS are actors of the infrastructure that securely manage their own credentials and otherwise sensitive data. More precisely, SM-DP+ and SM-DS are accredited by the GSMA’s Security Accreditation Scheme for Subscription Management (SAS-SM). They secure the communication with the LPA (LPAd/LPAe) using TLS with server (e.g. SM-DP+, SM-DS) authentication. This assumption extends the Base-PP assumption A.ACTORS.

V2.1 Page 113 of 172

### 7.4.5 Organisational Security Policies

The PP Module doesn’t introduce any new OSPs compared to the Base-PP.

## 7.5 Security Objectives

### 7.5.1 Security Objectives for the TOE

#### 7.5.1.1 Platform support functions O.SECURE-CHANNELS-LPAe

The TOE shall maintain secure channels between o LPAe and SM-DP+. o LPAe and SM-DS. The TOE shall ensure at any time: o that incoming messages are properly provided unaltered to the LPAe; o that any response messages are properly returned to the off-card entity. Communications shall be protected from unauthorized disclosure, modification and replay. This protection mechanism shall rely on the communication protection measures provided by the Runtime Environment and the PRE/PPI (see O.PRE-PPI).

### O.INTERNAL-SECURE-CHANNELS-LPAe

The TOE ensures that the communication shared secrets transmitted from the ECASD to the LPAe are protected from unauthorized disclosure or modification. This protection mechanism shall rely on the communication protection measures provided by the Runtime Environment.

#### 7.5.1.2 Data protection O.DATA-CONFIDENTIALITY-LPAe

The TOE shall avoid unauthorised disclosure of the secret keys which are part of the keyset D.LPAe_KEYS. *Application Note 57:* Amongst the components of the TOE, o PRE, PPI and Telecom Framework must protect the confidentiality of the sensitive data they process, while o applications must use the protection mechanisms provided by the Runtime Environment. This objective includes resistance to side channel attacks.

### O.DATA-INTEGRITY-LPAe

The TOE shall avoid unauthorised modification of the following data when managed or manipulated by the TOE: o Keys:

V2.1 Page 114 of 172

- D.LPAe
_KEYS; o Profile data:

- D.LPAe_PROFILE_USER_CODES,
- D.LPAe_PROFILE_DISPLAYED_ME
TADATA; o Management data:

- D.LPAe_DEVICE_INFO.
*Application Note 58:*

Amongst the components of the TOE, o PRE, PPI and Telecom Framework must protect the integrity of the sensitive data they process, while o applications must use the integrity protection mechanisms provided by the Runtime Environment.

### 7.5.2 Security Objectives for the Operational Environment

#### 7.5.2.1 Actors OE.SM-DP+

As defined in Base-PP. **OE.SM-DS**

### As defined in Base-PP.

### 7.5.3 Security Objectives Rationale

#### 7.5.3.1 Threats

<u>Unauthorized platform management</u>

**T.PLATFORM-MNG-INTERCEPTION-LPDe** The SM-DP+ transmits Profiles (Bound Profile Packages) to the LPAe (LPDe). Consequently, the TSF ensures: o Security of the transmission to the LPAe (O.SECURE-CHANNELS-LPAe and
O.INTERNAL-SECURE-CHANNELS-LPAe) by requiring authentication from SM-DP+, and protecting the transmission from unauthorized disclosure, modification and replay; These secure channels rely upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM).
OE.SM-DP+ ensures that the credentials related to the secure channels will not be disclosed when used by off-card actors.

**T.PLATFORM-MNG-INTERCEPTION-LDSe** The SM-DS transmits Events to the LPAe (LDSe). Consequently, the TSF ensures: o Security of the transmission to the (O.SECURE-CHANNELS-LPAe and
O.INTERNAL- SECURE-CHANNELS-LPAe) by requiring authentication from SM-DS, and protecting the transmission from unauthorized disclosure,
V2.1 Page 115 of 172

modification and replay; These secure channels rely upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM). OE.SM-DS ensures that the credentials related to the secure channels will not be disclosed when used by off-card actors.

**T.UNAUTHORIZED-PLATFORM-MNG-LPAe** The on-card access control policy relies upon the underlying Runtime Environment, which ensures confidentiality and integrity of application data (OE.RE.DATA-CONFIDENTIALITY and OE.RE.DATA- INTEGRITY). In order to ensure the secure operation of the Application Firewall, the following objectives for the operational environment are also required: o compliance to security guidelines for applications (OE.APPLICATIONS).
**T.PROFILE-MNG-ELIGIBILITY-LPAe** Device Info, transmitted by the LPAe to the eUICC for signature, is used by the SM-DP+ to perform the Eligibility Check prior to allowing profile download onto the eUICC. Consequently, the TSF ensures: o Security of the transmission among the LPAe and other security domains of the
TOE (O.INTERNAL-SECURE-CHANNELS-LPAe) by protecting the transmission from unauthorized disclosure, modification and replay; These secure channel relies upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM). OE.SM-DP+ ensures that the credentials related to the secure channels will not be disclosed when used by off-card actors.

O.DATA-INTEGRITY-LPAe and OE.RE.DATA-INTEGRITY ensure that the integrity of Device Info and eUICCInfo2 is protected at the eUICC level. <u>Second level threats</u>
**T.LOGICAL-ATTACK-LPAe** This threat is covered by controlling the information flow between the LPAe security domain and the platform layer or any native/OS part of the TOE. As such it is covered: o by the APIs provided by the Runtime Environment (OE.RE.API); o by the APIs of the TSF (O.API). The API of LPAe shall ensure atomic transactions (OE.IC.SUPPORT). Whenever sensitive data of the TOE are processed by LPAe, confidentiality and integrity must be protected at all times by the Runtime Environment (OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA-INTEGRITY). However these sensitive data are also be processed by the Platform layer of the TOE, which are not protected by these mechanisms. Consequently, o the TOE itself must ensure the correct operation of the Platform layer (PRE, PPI, and Telecom Framework (O.OPERATE)), and o the Platform layer must protect the confidentiality and integrity of the sensitive data it processes, while applications must use the protection mechanisms provided by the Runtime Environment (O.DATA-CONFIDENTIALITY,
O.DATA-INTEGRITY).
The following objectives for the operational environment are also required: o prevention of unauthorized code execution by LPAe (OE.RE.CODE-EXE), o compliance to security guidelines for applications (OE.APPLICATIONS).

V2.1 Page 116 of 172

**T.PHYSICAL-ATTACK-LPAe** This threat is countered mainly by physical protections which rely on the underlying Platform and are therefore an environmental issue. The security objectives OE.IC.SUPPORT and OE.IC.RECOVERY protect sensitive assets of the Platform against loss of integrity and confidentiality and especially ensure the TSFs cannot be bypassed or altered. In particular, the security objective OE.IC.SUPPORT provides functionality to ensure atomicity of sensitive operations, secure low level access control and protection against bypassing of the security features of the TOE. In particular, it explicitly ensures the independent protection in integrity of the Platform data. Since the TOE cannot only rely on the IC protection measures, the TOE shall enforce any necessary mechanism to ensure resistance against side channels (O.DATA- CONFIDENTIALITY-LPAe). For the same reason, the Runtime Environment (to which Java Card System can be an implementation) security architecture must cover side channels (OE.RE.DATA-CONFIDENTIALITY).
#### 7.5.3.2 Assumptions

**A.ACTORS-LPAe** This assumption is upheld by objectives OE.SM-DP+ and OE.SM-DS which ensure that credentials and otherwise sensitive data will be managed correctly by this actors of the infrastructure.
#### 7.5.3.3 SPD and Security Objectives

|Threats|Security Objectives|Rationale|
|---|---|---|
|T.PLATFORM-MNG- INTERCEPTION- LPDe|OE.RE.SECURE-COMM, OE.SM-DP+, O.SECURE- CHANNELS-LPAe, O.INTERNAL- SECURE-CHANNELS- LPAe|Section 7.5.3|
|T.PLATFORM-MNG- INTERCEPTION- LDSe|OE.RE.SECURE-COMM, OE.SM-DS, O.SECURE- CHANNELS-LPAe, O.INTERNAL-SECURE- CHANNELS- LPAe|Section 7.5.3|
|T.UNAUTHORIZED- PLATFORM-MNG- LPAe|OE.APPLICATIONS, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY|Section 7.5.3|
|T.PROFILE-MNG- ELIGIBILITY- LPAe|OE.RE.SECURE-COMM, O.INTERNAL-SECURE- CHANNELS-LPAe, O.DATA-INTEGRITY-LPAe, OE.SM-DP+, OE.RE.DATA-INTEGRITY|Section 7.5.3|
|T.LOGICAL- ATTACK- LPAe|O.OPERATE, O.API, OE.RE.API, OE.RE.CODE- EXE, OE.APPLICATIONS, O.DATA- CONFIDENTIALITY- LPAe, O.DATA-INTEGRITY- LPAe, OE.IC.SUPPORT, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY|Section 7.5.3|
|T.PHYSICAL- ATTACK- LPAe|O.DATA-CONFIDENTIALITY-LPAe, OE.IC.SUPPORT, OE.IC.RECOVERY, OE.RE.DATA-CONFIDENTIALITY|Section 7.5.3|

**Table 12 Threats and Security Objectives – Coverage**

**Table 13 Void**

### Assumptions Security Objectives for the Operational Rationale

### Environment

A.ACTORS-LPAe OE.SM-DS, OE.SM-DP+ Section 7.5.3
V2.1 Page 117 of 172

**Table 14 Assumptions and Security Objectives for the Operational Environment – Coverage**

**Table 15 Void**

## 7.6 Extended Requirements

### 7.6.1 Void

## 7.7 Security Requirements

In order to define the Security Functional Requirements, Part 2 of the Common Criteria was used. Some Security Functional Requirements have been refined. The refinements are described below the associated SFR. The refinement operation is used to add detail to a requirement, and, thus, further restricts a requirement. These refinements are interpretation refinement, and are described as an extra paragraph, starting with the word “Refinement”. The selection operation is used to select one or more options provided by the CC in stating a requirement. Selections having been made by the PP author are denoted as underlined text. Selections to be filled in by the ST author appear in square brackets with an indication that a selection is to be made [selection:] and are italicised. The assignment operation is used to assign a specific value to an unspecified parameter, such as the length of a password. Assignments having been made by the PP author are denoted by showing as bold text. Assignments to be filled in by the ST author appear in square brackets with an indication that an assignment is to be made [assignment:] and are italicised. In some other cases the assignment made by the PP authors defines an assignment to be performed by the ST author. Thus this text is both bold and italicized (see for example the SFR FIA_UID.1/LPAe). The iteration operation is used when a component is repeated with varying operations. Iteration is denoted by showing a slash “/”, and the iteration indicator after the component identifier.

### 7.7.1 Security Functional Requirements

#### 7.7.1.1 Introduction

This Protection Profile module defines the following security policy:

- LPAe information flow control SFP.
All roles used in the security policy are defined either as users or subjects in sections 3.2 and

7.4.2. A role is defined as a user if it does not belong to the TOE, or as a subject if it is a part of the TOE. This PP-Module only refers to remote users (U.SM-DS and U.SM-DP+). <u>LPAe information flow control SFP</u>
V2.1 Page 118 of 172

Base-PP TOE

**LPAe information flow control SFP** Commands from *remote* to *local* actors of the TOE are transmitted in secure channels (SCP11)

- These secure channels are built upon security attributes of the users and of the TSF (the keysets: **D.SECRETS**, **D.LPAe_KEYS**)
U.SM-DS U.SM-DP+
**Figure 20: LPAe Information flow control SFP**

<u>Security attributes used in SFRs for the LPAe module</u>

|Security attribute|Details|Relationship to assets|
|---|---|---|
|LPAe session keys (D.LPAe_KEYS)|The session keys for the TLS connection (version 1.2 or greater) between LPAe and SM-DP+ and SM-DS.|This asset is described in section 7.4.1.2 Keys.|
|CERT.DSauth. E CDSA CERT.DS.TL S CERT.DP.TL S|Certificates of U.SM-DS and U.SM-DP+ that are used by the TOE to authenticate this user. These certificates are issued by the eSIM CA or a Public CA. The TOE can verify this certificate using the eSIM CA or a Public CA public key.|These attributes are not assets of this Protection Profile. The eSIM CA public key is described as the asset D.PK.CI.ECDSA in section 3.1.2.3 Identity management data.|
|SM-DS OID(s)|SM-DS OID is the identification Root SM- DS. The Root SM-DS address(es) are unique and filled in the eUICC. The Root SM-DS(s) are configured at the time of Device manufacture and is invariant.|These attribute is included in the D.PLATFORM_DATA described in section 3.1.2.2 Management data.|

**Table 16 Definition of the security attributes of LPAe module**

#### 7.7.1.2 Identification and Authentication

This package describes the identification and authentication measures of

### the TOE: The TOE must:

V2.1 Page 119 of 172

- identify the remote user U.SM-DS by its SM-DS OID. The TOE must:
- authenticate U.SM-DS using CERT.DSauth.ECDSA.
The TOE shall bind the off-card and on-card users to internal subjects:

- U.SM-DP+ is bound to S.LPAe,
- U.SM-DS is bound to S.LPAe.
The TOE shall eventually provide a means to prove its identity to off-card users.

### FIA_UID.1/LPAe Timing of identification

**FIA_UID.1.1/LPAe** The TSF shall allow o **application selection** o **requesting data that identifies the eUICC** o **[assignment: *list of additional TSF mediated actions*].**on behalf of the user to be performed before the user is identified.

**FIA_UID.1.2/LPAe** The TSF shall require each user to be successfully identified before allowing any other TSF-mediated actions on behalf of that user.

### Application Note 59:

This SFR is related to the identification of the following external (remote) user of the TOE:

- U.SM-DP+
- U.SM-DS.
Application selection is authorized before identification since it may be required to provide the identification of the eUICC to the remote user.

### FIA_UAU.1/LPAe Timing of authentication

**FIA_UAU.1.1/LPAe** The TSF shall allow o **application selection** o **requesting data that identifies the eUICC** o **user identification** o **[assignment: *list of additional TSF mediated actions*]** on behalf of the user to be performed before the user is authenticated.

**FIA_UAU.1.2/LPAe** The TSF shall require each user to be successfully authenticated before allowing any other TSF-mediated actions on behalf of that user.

### Application Note 60:

This SFR is related to the authentication of the following external (remote) user of the TOE:

- U.SM-DP+
V2.1 Page 120 of 172

- U.SM-DS.
As the cryptographic mechanisms used for the authentication may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFRs.

The ST writer shall add FCS_COP.1 requirements to include the requirements stated by [24]:

- A U.SM-DP+ must be authenticated by verifying its ECDSA signature, using the public key included in its certificates (CERT.DPauth.ECDSA, CERT.DPpb.ECDSA and CERT.DP.TLS), as well as the public key of the eSIM CA (D.PK.CI.ECDSA).
- A U.SM-DS must be authenticated by verifying its ECDSA signature, using the public keys included in its certificates (CERT.DSauth.ECDSA and CERT.DS.TLS), as well as the public key of the eSIM CA (D.PK.CI.ECDSA).
Regarding the use of ECDSA signature verification, the underlying elliptic curve cryptography must be compliant with at least one of the elliptic curves referenced for that purpose in SGP.22 [24].

### FIA_USB.1/LPAe User-subject binding

**FIA_USB.1.1/LPAe** The TSF shall associate the following user security attributes with subjects acting on the behalf of that user: o **SM-DP+ OID is associated to S.LPAe, acting on behalf of U.SM-DP+** o **SM-DS OID is associated to S.LPAe, acting on behalf of U.SM-DS**.

**FIA_USB.1.2/LPAe** The TSF shall enforce the following rules on the initial association of user security attributes with subjects acting on the behalf of users: o **Initial association of SM-DP+ OID requires U.SM-** **DP+ to be authenticated via "CERT.DPauth.ECDSA"** o **Initial association of SM-DS OID requires U.SM-DS to be authenticated** **via "CERT.DSauth.ECDSA"**.

**FIA_USB.1.3/LPAe** The TSF shall enforce the following rules governing changes to the user security attributes associated with subjects acting on the behalf of users: o **change of SM-DP+ OID requires U.SM-DP+ to be authenticated via** **"CERT.DPauth.ECDSA"** o **change of SM-DS OID requires U.SM-DS to be authenticated via** **"CERT.DSauth.ECDSA"**.

### Application Note 61:

This SFR is related to the binding of external (remote) users to local subjects or users of the TOE:

- U.SM-DP+ binds to a subject (S.LPAe)
- U.SM-DS binds to a subject (S.LPAe)
### FIA_UAU.4/LPAe Single-use authentication mechanisms

V2.1 Page 121 of 172

**FIA_UAU.4.1/LPAe** The TSF shall prevent reuse of authentication data related to **the** **authentication mechanism used to open a secure communication channel between the LPAe and**

o **U.SM-DP+** o **U.SM-DS**.

### Application Note 62:

This SFR is related to the authentication of external (remote) users of the TOE:

- U.SM-DP+
- U.SM-DS
### FIA_ATD.1/LPAe User attribute definition

**FIA_ATD.1.1/LPAe** The TSF shall maintain the following list of security attributes belonging to individual users: o **CERT.DP.TLS belonging to U.SM-DP+** o **CERT.DS.TLS belonging to U.SM-DS**.

#### 7.7.1.3 Comminication

This package describes how the TSF shall protect communications with external

users. The TSF shall enforce secure channels (FTP_ITC.1/LPAe and

FTP_ITC.2/LPAe):

- between U.SM-DP+ and S.LPAe
- between U.SM-DS and S.LPAe
These secure channels are used to import commands and objects, thus requiring that these commands and objects are consistently interpreted by the TSF (FPT_TDC.1/LPAe).

These secure channels are established according to a security policy (*LPAe information* *flow control SFP* described in FDP_IFC.1/LPAe and FDP_IFF.1/LPAe). This policy specifically requires protection of the confidentiality (FDP_UCT.1/LPAe) and integrity (FDP_UIT.1/LPAe) of transmitted information.

The TSF must use cryptographic means to enforce this protection, and securely manage the associated keysets:

- generation and deletion of D.LPAe_KEYS and certificates (FCS_CKM.1/SCP- SM, FCS_CKM.6/SCP-SM, FCS_CKM.2/SCP-MNO, FCS_CKM.6/SCP-MNO, FCS_CKM.1/LPAe and FCS_CKM.6/LPAe).
### FDP_IFC.1/LPAe Subset information flow control

V2.1 Page 122 of 172

|||FDP_IFC.1.1/LPAe on o • • o||users/subjects: U.SM-DP+ and S.LPAe U.SM-DS and S.LPAe|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile The TSF shall enforce the information: transmission of commands||.|LPAe information flow control SFP||Non-confidential|
|---|---|---|---|---|---|---|---|---|---|---|
||• •|FDP_IFF.1.1/LPAe o • • o FDP_IFF.1.2/LPAe [assignment: FDP_IFF.1.3/LPAe FDP_IFF.1.4/LPAe following FDP_IFF.1.5/LPAe following rules: o o Application Note 63:|control SFP rules rules: authorise information flows|FDP_IFF.1/LPAe Simple security attributes users/subjects:]. [assignment: For SM-DP+: Section 5.6 For SM-DS: Section 5.8 FTP_ITC.1/LPAe Inter-TSF trusted channel|The TSF shall enforce the based on the following types of subject and information security attributes: information: transmission of commands hold between subject and information security attributes The TSF shall enforce the [assignment: rules,]. it is not performed in a TLS secure channel; is not performed in a TLS secure channel More details on the secure channels can be found in SGP.22 [24]|U.SM-DP+ and S.LPAe, with security attribute D.LPAe_KEYS U.SM-DS and S.LPAe, with security attribute D.LPAe_KEYS subject and controlled information via a controlled operation if the following rules hold: based on The TOE shall reject communication between U.SM-DP+ and S.LPAe if The TOE shall reject communication between U.SM-DS and S.LPAe if it|. The TSF shall permit an information flow between a controlled for each operation, the security attribute-based relationship that must The TSF shall explicitly authorise an information flow based on the security The TSF shall explicitly deny an information flow based on the.|LPAe information flow control SFP]. attributes,|additional information flow that|explicitly|
|V2.1||FTP_ITC.1.1/LPAe FTP_ITC.1.2/LPAe||from modification or disclosure.|The TSF shall permit|another trusted IT product that is logically distinct from other communication channels and provides assured identification of its end points and protection of the channel data|The TSF shall provide a communication channel between itself and|another trusted IT product||to initiate Page 123 of 172|

### communication via the trusted channel.

**FTP_ITC.1.3/LPAe** The TSF shall initiate communication via the trusted channel for [assignment: *list of functions for which a trusted channel is required*].

### Application Note 64:

As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [24]:

- The secure channels from the LPAe to SM-DP+ and SM-DS must be TLS with server authentication
Related keys are generated on-card (D.LPAe_KEYS); see FCS_CKM.1/LPAe.

In terms of commands, the TSF shall permit remote actors to initiate communication via a trusted channel in the following cases:

- The TSF shall permit the LPAe to open a TLS secure channel to SM-DP+ and transmit the following operations: o ES9+.InitiateAuthentication o ES9+.GetBoundProfilePackage o ES9+.AuthenticateClient o ES9+.HandeNotification o ES9+.CancelSession
- The TSF shall permit the LPAe to open a TLS secure channel to SM-DS and transmit the following operations: o ES11.InitiateAuthentication o ES11.AuthenticateClient
### FDP_ITC.2/LPAe Import of user data with security attributes

**FDP_ITC.2.1/LPAe** The TSF shall enforce the **LPAe information flow control SFP** when importing user data, controlled under the SFP, from outside of the TOE.

**FDP_ITC.2.2/LPAe** The TSF shall use the security attributes associated with the imported user data.

**FDP_ITC.2.3/LPAe** The TSF shall ensure that the protocol used provides for the unambiguous association between the security attributes and the user data received.

**FDP_ITC.2.4/LPAe** The TSF shall ensure that interpretation of the security attributes of the imported user data is as intended by the source of the user data.

**FDP_ITC.2.5/LPAe** The TSF shall enforce the following rules when importing user data controlled under the SFP from outside the TOE: [assignment: *additional importation* *control rules*].

V2.1 Page 124 of 172

### FPT_TDC.1/LPAe Inter-TSF basic TSF data consistency

**FPT_TDC.1.1/LPAe** The TSF shall provide the capability to consistently interpret o **Commands from U.SM-DP+ and U.SM-DS** o **Downloaded objects from U.SM-DP+** when shared between the TSF and another trusted IT product.

**FPT_TDC.1.2/LPAe** The TSF shall use [assignment: *list of interpretation rules to be* *applied by the TSF*] when interpreting the TSF data from <u>another trusted IT product</u>.

### Application Note 65:

The commands related to the SFRs FPT_TDC.1/LPAe, FDP_IFC.1/LPAe, FDP_IFF.1/LPAe and the Downloaded objects related to this SFR FPT_TDC.1/LPAe are listed below:

- SM-DP+ commands o ES9+.InitiateAuthentication o ES9+.GetBoundProfilePackage o ES9+.AuthenticateClient o ES9+.HandeNotification o ES9+.CancelSession
- Downloaded objects from SM-DP+ o Session keys o Bound Profile Package
- SM-DS commands o ES11.InitiateAuthentication o ES11.AuthenticateClient
### FDP_UCT.1/LPAe Basic data exchange confidentiality

**FDP_UCT.1.1/LPAe** The TSF shall enforce the **LPAe information flow control SFP** to <u>receive</u> user data in a manner protected from unauthorised disclosure.

### Application Note 66:

This SFR is related to the protection of:

- Bound Profile Packages downloaded from SM-DP+.
As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [24]: Confidentiality of communication must be addressed by the use of AES in CBC mode (NIST 800-38A) with a minimum key size of 128 bits.

Related keys are generated on-card (D.LPAe_KEYS); see FCS_CKM.1/LPAe for further

V2.1 Page 125 of 172

details.

### FDP_UIT.1/LPAe Data exchange integrity

**FDP_UIT.1.1/LPAe** The TSF shall enforce the **LPAe information flow control SFP** to receive user data in a manner protected from <u>modification, deletion, insertion and</u> <u>replay</u> errors.

**FDP_UIT.1.2/LPAe** The TSF shall be able to determine on receipt of user data, whether <u>modification, deletion, insertion and replay</u> has occurred.

### Application Note 67:

This SFR is related to the protection of:

- Bound Profile Packages downloaded from SM-DP+;
- Commands received from to SM-DP+ and SM-DS.
As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [24]: Integrity of communication must be addressed by the use of AES in CMAC mode (NIST SP 800-38B) with a minimum key size of 128 bits and a MAC length of 64 bits.

Related keys are generated on-card (D.LPAe_KEYS); see FCS_CKM.1/LPAe for further details.

### FCS_CKM.1/LPAe Cryptographic key generation

**FCS_CKM.1.1/LPAe** The TSF shall generate cryptographic keys in accordance with a specified cryptographic key generation algorithm **Elliptic Curves Key** **Agreement (ECKA)** and specified cryptographic key sizes **256** that meet the following: [**assignment**: ***at least one elliptic curve referenced in SGP.22 [24]***]

### Application Note 68:

This key generation mechanism is used to generate:

- D.LPAe_KEYS keys.
The Elliptic Curve cryptography used for this key agreement may be provided by the underlying Platform. Consequently this PP does not include the corresponding FCS_COP.1 SFR.

### FCS_CKM.6/LPAe Cryptographic key destruction

V2.1 Page 126 of 172

**FCS_CKM.6.1/LPAe** The TSF shall destroy **D.LPAe_KEYS** when [selection: *no longer* *needed, [assignment: other circumstances for key or keying material destruction*]]. **FCS_CKM.6.2/ LPAe** The TSF shall destroy cryptographic keys and keying material specified by FCS_CKM.6.1/LPAe in accordance with a specified cryptographic key destruction method [assignment: *cryptographic key destruction method*] that meets the following: [assignment: *list of standards*].

•

#### 7.7.1.4 Security management

This package includes several supporting security functions:

- User data and TSF self-protection measures: o TOE emanation (FPT_EMS.1/LPAe) o protection from integrity errors (FDP_SDI.1/LPAe) o residual data protection (FDP_RIP.1/LPAe)
- Security management measures: o Management of roles (FMT_SMR.1/LPAe) and function (FMT_SMF.1/LPAe)
### FPT_EMS.1/LPAe TOE Emanation

**FPT_EMS.1.1/LPAe** The TSF shall ensure that the TOE does not emit emissions over its attack surface in such amount that these emissions enable access to TSF data and user data as specified in <table>

|ID|Emission|Attack surface|TSF data|User data|
|---|---|---|---|---|
|1|[assignment: list of types of emissions]|Any|D.LPAe_KEYS|[assignment: list of types of user data]|

### Application Note 70:

The TOE shall prevent attacks against the secret data of the TOE where the attack is based on external observable physical phenomena of the TOE. Such attacks may be observable at the interfaces of the TOE or may originate from internal operation of the TOE or may originate from an attacker that varies the physical environment under which the TOE operates. The set of measurable physical phenomena is influenced by the technology employed to implement the TOE.

Examples of measurable phenomena are variations in the power consumption, the timing of transitions of internal states, electromagnetic radiation due to internal operation, radio emission. Due to the heterogeneous nature of the technologies that may cause such emanations, evaluation against state-of-the-art attacks applicable to the technologies employed by the TOE is assumed. Examples of such attacks are, but are not limited to, evaluation of TOE's electromagnetic radiation, simple power analysis (SPA), differential power analysis (DPA), timing attacks, and so on.

V2.1 Page 127 of 172

||||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile|Non-confidential|
|---|---|---|---|---|---|---|
|||||FDP_SDI.1/LPAe Stored data integrity monitoring|||
||Refinement:|FDP_SDI.1.1/LPAe the TSF for sensitive data o • • • • FDP_RIP.1.1/LPAe o FMT_SMF.1.1/LPAe|Profile data E_INFO o allocation of the resource to functions: [assignment: FMT_SMR.1/LPAe Security roles|integrity errors. protected against unauthorized modification: ETADATA o Management data D.LPAe_DEVIC Keys LPAe_KEYS resource is made unavailable upon the D.LPAe_KEYS.|The notion of integrity-sensitive data covers the following assets that require to be D.LPAe_PROFILE_USER_CODES D.LPAe_PROFILE_DISPLAYED_M FDP_RIP.1/LPAe Subset residual information protection the following objects: FMT_SMF.1/LPAe Specification of Management Functions|The TSF shall monitor user data stored in containers controlled by on all objects, based on the following attributes: integrity- The TSF shall ensure that any previous information content of a deallocation of the resource from and The TSF shall be capable of performing the following management list of management functions to be provided by the TSF].|
|7.7.2 V2.1||FMT_SMR.1.1/LPAe o • o • FMT_SMR.1.2/LPAe Application Note 71: cover all SFRs.|Subjects: S.LPAe|External users: U.SM-DS.|The TSF shall maintain the roles The TSF shall be able to associate users with roles. The roles defined here correspond to the users and subjects defined in Section 3.2 Security Assurance Requirements There are no new SARs stated for this PP-Module, since the Base-PP SARs suffice to|Page 128 of 172|

### 7.7.3 Security Requirements Rationale

#### 7.7.3.1 Objectives

|Security objectives for the TOE Platform support functions O.SECURE-CHANNELS-LPAe (FDP_IFC.1/LPAe, FPT_TDC.1/LPAe, modification. Identification and establish these secure channels. O.INTERNAL-SECURE-CHANNELS-LPAe ECASD and LPAe. FDP_SDI.1/LPAe ensures deallocated resources. Data protection O.DATA-CONFIDENTIALITY-LPAe from off-card actor. O.DATA-INTEGRITY-LPAe card actors. 7.7.3.2|All SFRs relative to the ES9+ and ES11 interfaces FDP_IFF.1/LPAe, FTP_ITC.1/LPAe, FDP_ITC.2/LPAe, FDP_UCT.1/LPAe, FDP_UIT.1/LPAe, FCS_CKM.1/LPAe, FCS_CKM.6/LPAe) cover this security objective by enforcing the LPAe information flow control SFP that ensures that transmitted commands and data are protected from unauthorized disclosure and authentication SFRs (FIA_UID.1/LPAe, FIA_UAU.1/LPAe, FIA_USB.1/LPAe, FIA_UAU.4/LPAe) support this security objective by requiring authentication and identification from the distant SM-DP+ and SM-DS in order to FIA_ATD.1/LPAe, FIA_ATD.1/Base, FMT_MSA.1/CERT_KEYS and FMT_MSA.3 address the management of the security attributes used by the SFP. FMT_SMF.1/LPAe and FMT_SMR.1/LPAe support these SFRs by providing management of roles and management of functions. FPT_EMS.1/LPAe ensures that secret data stored or transmitted within the TOE shall not be disclosed in cases of side channel attacks. This includes in particular secrets (asset D.SECRETS) if transmitted between that the secrets cannot be modified transmission. FDP_RIP.1/LPAe ensures that the secrets cannot be recovered from FDP_UCT.1/LPAe addresses the reception of data FPT_EMS.1/LPAe ensures that secret data stored or transmitted within the TOE shall not be disclosed in cases of side channel attacks. FDP_RIP.1/LPAe ensures that no residual confidential data is available. FDP_UIT.1/LPAe addresses the reception of data from off- FDP_SDI.1/LPAe specifies the data that is monitored in case of an integrity breach. Rationale tables of Security Objectives and SFRs|during this|
|---|---|---|
|Security Objectives|Security Functional Requirements|Rationale|

V2.1 Page 129 of 172

|O.SECURE- CHANNELS- LPAe|FMT_MSA.1/CERT_KEYS, FMT_SMF.1/LPAe, FMT_SMR.1/LPAe, FIA_UID.1/LPAe, FIA_UAU.1/LPAe, FIA_USB.1/LPAe, FIA_UAU.4/LPAe, FIA_ATD.1/LPAe, FDP_IFF.1/LPAe, FTP_ITC.1/LPAe, FDP_ITC.2/LPAe, FPT_TDC.1/LPAe, FDP_UIT.1/LPAe, FCS_CKM.1/LPAe, FCS_CKM.6/LPAe, FDP_IFC.1/LPAe, FDP_UCT.1/LPAe, FIA_ATD.1/Base, FMT_MSA.3|Section 7.7.3.1|
|---|---|---|
|O.INTERNAL- SECURE- CHANNELS-LPAe|FPT_EMS.1/LPAe, FDP_SDI.1/LPAe, FDP_RIP.1/LPAe|Section 7.7.3.1|
|O.DATA- CONFIDENTIALITY- LPAe|FPT_EMS.1/LPAe, FDP_RIP.1/LPAe, FDP_UCT.1/LPAe|Section 7.7.3.1|
|O.DATA-INTEGRITY-LPAe FDP_SDI.1/LPAe|, FDP_UIT.1/LPAe|Section 7.7.3.1|

**Table 17 Security Objectives and SFRs – Coverage**

**Table 18 Void**

#### 7.7.3.3 Dependecies

##### 7.7.3.3.1 SFRs Dependencies

|Requirements|CC Dependencies|Satisfied Dependencies|
|---|---|---|
|FIA_UID.1/LPAe|No Dependencies||
|FIA_UAU.1/LPAe|(FIA_UID.1)|FIA_UID.1/LPAe|
|FIA_USB.1/LPAe|(FIA_ATD.1)|FIA_ATD.1/LPAe|
|FIA_UAU.4/LPAe|No Dependencies||
|FIA_ATD.1/LPAe|No Dependencies||
|FDP_IFC.1/LPAe|(FDP_IFF.1)|FDP_IFF.1/LPAe|
|FDP_IFF.1/LPAe|(FDP_IFC.1) and (FMT_MSA.3)|FMT_MSA.3, FDP_IFC.1/LPAe|
|FTP_ITC.1/LPAe|No Dependencies||
|FDP_ITC.2/LPAe|(FDP_ACC.1 or FDP_IFC.1) and (FPT_TDC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/LPAe, FTP_ITC.1/LPAe, FPT_TDC.1/LPAe|
|FPT_TDC.1/LPAe|No Dependencies||
|FDP_UCT.1/LPAe|(FDP_ACC.1 or FDP_IFC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/LPAe, FTP_ITC.1/LPAe|

V2.1 Page 130 of 172

|FDP_UIT.1/LPAe|(FDP_ACC.1 or FDP_IFC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/LPAe, FTP_ITC.1/LPAe|
|---|---|---|
|FCS_CKM.1/LPAe|(FCS_CKM.2 or FCS_CKM.5 or FCS_COP.1) and (FCS_RBG.1 or FCS_RNG.1) and (FCS_CKM.6)|FCS_COP.1 {Either by composition or claim in ST} FCS_RNG.1 FCS_CKM.6/LPAe|
|FCS_CKM.6/LPAe|(FCS_CKM.1 or FDP_ITC.1 or FDP_ITC.2) or FCS_CKM.5)|FDP_ITC.2/LPAe|
|FPT_EMS.1/LPAe|No Dependencies||
|FDP_SDI.1/LPAe|No Dependencies||
|FDP_RIP.1/LPAe|No Dependencies||
|FMT_SMF.1/LPAe|No Dependencies||
|FMT_SMR.1/LPAe|(FIA_UID.1)|FIA_UID.1/LPAe|

**Table 19 SFRs Dependencies**

### Rationale for the exclusion of Dependencies

##### 7.7.3.3.2 SAR Dependencies

The module does not add new SARs compared to the Base-PP, therefore no additional dependencies are introduced.

# 8 LPAe PP-configuration

## 8.1 Introduction

### 8.1.1 Reference

**Title**: LPAe Configuration for eUICC for Consumer Devices Protection Profile **Author**: GSMA **Editor**: GSMA **Reference:** SGP.25.Base+LPAe **Version**: 2.1

V2.1 Page 131 of 172

**CC Version**: CC:2022 release 1 **Assurance Level**: EAL4 augmented with ALC_DVS.2 and AVA_VAN.5 **General Status**: Complete **Keywords**: eUICC, Consumer Devices, Remote SIM Provisioning

### 8.1.2 TOE Overview

The scope of this PP-Configuration is to describe the security functionality for the Base PP and the embedded Local Profile Assistant (LPAe).

For details in respect to usage and security features, please refer to section 1.2.2 and 7.1.3.

For details in respect to “Non-TOE HW/SW/FW Available to the TOE” please refer to section

7.1.3.3.
#### 8.1.2.1 TOE type

The TOE type of this PP-Configuration is software.

## 8.2 Components statement

This PP-Configuration is identified as: *LPAe Configuration for eUICC for Consumer* *Devices Protection Profile*., version 2.1 and defined in the current section 8. This configuration has one single Base-PP: *eUICC for Consumer and IoT Devices* *Protection Profile*, version 2.1 and defined in the current document’s sections 1 to 6. This configuration consists of the Base-PP together with the PP-Module *LPAe Module* *for eUICC for Consumer Devices Protection Profile*, version 2.1 and defined in the current document’s section 7. The TOE type defined in the base PP is software, the PP module also defines the TOE type as software. Therefore the resulting TOE type is also software.

## 8.3 Conformance statement

This Protection Profile configuration is conformant to Common Criteria 2022 release 1.

This Protection Profile requires demonstrable conformance (as defined in [37]) of any ST or PP claiming conformance to this PP Configuration.

### This Protection Profile is conformant to:

-CC Part 2 [38] (conformant), -CC Part 3 [39] (conformant), -CC Part 5 [40].

## 8.4 SAR statement

The assurance requirement of this Protection Profile is EAL4 augmented. Augmentation

V2.1 Page 132 of 172

results from the selection of: -ALC_DVS.2 Sufficiency of security measures, and -AVA_VAN.5 Advanced methodical vulnerability analysis.

ADV_ARC.1 is refined to add a particular set of verifications on top of the existing requirement.

The following assurance requirement augmentation is optional but suggested: - ALC_FLR.2 Flaw Reporting Procedures.

The base PP and the PP configuration require the same assurance package. Therefore, the protection of all assets is evaluated according the same assurance level.

## 8.5 Consistency Rationale

This PP-Configuration consists of a single PP-Module and its single Base-PP, as it is described in the previous section. Therefore, the consistency rationale provided in the PP- Module is also valid for this PP-configuration. As it is described in the previous section, the TOE type defined in the Base-PP and PP- Module is the same, and therefore consistent.

V2.1 Page 133 of 172

# 9 IPAe PP-module

## 9.1 Introduction

### 9.1.1 PP-Module Identification

**Title**: IPAe Module for eUICC for IoT Devices Protection Profile **Base-PP**: eUICC for Consumer and IoT Devices Protection Profile v2.1 **Author**: GSMA **Editor**: GSMA **Reference:** SGP.25.IPAe **Version**: 2.1 **CC Version**: CC:2022 release 1 **Assurance Level**: EAL4 augmented with ALC_DVS.2 and AVA_VAN.5 **General Status**: Complete

**Keywords**: eUICC, IoT Devices, Remote SIM Provisioning

### 9.1.2 Base-PP

The base Protection Profile for this PP-module is *eUICC for Consumer and IoT Devices* *Protection Profile v2.1* described in the sections 1–6 of this document.

### 9.1.3 TOE Overview

The scope of this PP-Module is to describe the security functionality forthe embedded IoT Profile Assistant (IPAe) which provides multiple distinc functions: the Profile Download, the Discovery Service, the Notification Handling, Conveying PSMO, eCO and related results. IPAe is part of the Application Layer.

#### 9.1.3.1 TOE type and TOE major security features

The TOE type of this PP-Module is software. This PP-Module only includes the brick showed (in blue) on the figure hereafter

V2.1 Page 134 of 172

**Figure 21 Scope of the TOE**

<u>Application Layer</u>

*IPAe* IPAe is a unit of the Application layer. It has the same functions as the (optional) non-TOE on- device unit IPAd. The technical implementation of IPAe is up to the EUM. For example, the IPAe may be a feature of the ISD-R. The IPAe can use the eUICC Rules Authorisation Table (RAT) to determine whether or not a Profile containing Profile Policy Rules (PPRs) is authorised to be installed on the eUICC.

#### 9.1.3.2 TOE life-cycle

The IPAe software unit is added at Phase C of the eUICC life-cycle (see Section 1.2.3.1).

#### 9.1.3.3 Non-TOE HW/SW/FW Available to the TOE

<u>TOE interfaces</u>

V2.1 Page 135 of 172

**Figure 22 TOE interfaces**

As shown on Figure 21, the TOE (shown in blue) has the following interfaces (shown in red):

- With the provisioning infrastructure, consisting in eIM, SM-DS and SM-DP+ (identified ESipa, ES11 and ES9+ in [36]).
### <u>Description of Non-TOE HW/FW/SW and systems</u>

This PP module inherits all of the non-TOE components of the Base-PP (see Section

1.2.4.2), i.e., the following components: IC, IPAd, ES, Runtime Environment, IoT Device, MNO- SD and applications, a Remote provisioning infrastructure.
In addition to the above inherited components, this PP module also interacts with the non- TOE system *IPAe remote provisioning infrastructure*, described in the next subsection.

#### 9.1.3.4 IPAe remote provisioning infrastructure

The following figure describes the communication channels of the architecture when the IPA is located in the eUICC.

V2.1 Page 136 of 172

**Figure 23 IPAe remote provisioning infrastructure**

The TOE communicates with remote servers of:

- SM-DS, which provides mechanisms for discovery of SM-DP+s;
- SM-DP+, which provides Platform and Profile management commands as wellESoent as Profiles.
- eIM, which is responsible for remote Profile State Management Operations (PSMO) on a single IoT Device or a fleet of IoT Devices. The TOE SHALL require the use of secure channels for these interfaces. The keys and certificates required for these operations on the TOE are exchanged/generated during operational use of the TOE. Identities (in terms of certificates) rely on a root of trust called the eSIM CA, whose public key is stored pre-issuance on the eUICC. The remote servers and, if any, the Devices (such a HSM) from which the keys are obtained are referred as Trusted IT products.
### 9.1.4 Summary of the security problem

#### 9.1.4.1 High-level view of threats

The threats considered in this PP-Module correspond to the high-level scenarios described hereafter.

<u>“First-level” threats: Unauthorised Platform Management</u> These first-level threats arise when the secure links to the IPAe are compromised:

- An attacker alters or eavesdrops the transmission between eUICC and SM-DP+ (link ES9+), in order to compromise the platform management process.
- An attacker alters or eavesdrops the transmission between eUICC and SM-DS (link ES11), in order to compromise the discovery process.
V2.1 Page 137 of 172

- An attacker alters or eavesdrops the transmission between eUICC and eIM (ESipa), in order to compromise eIM Profile downloads.
- An on-card application: o modifies or discloses IPAe data; o executes or modifies operations from IPAe. <u>“Second-level” threats</u>
### Logical attacks

An on-card malicious application bypasses the platform security measures by logical means, in order to disclose or modify sensitive data when they are processed by the Platform. An example of such a threat would consist of using buffer overflows to access confidential data manipulated by native libraries. This threat also includes cases of unauthorized code execution by applications.

#### 9.1.4.2 Physical attacks

The attacker discloses or modifies the design of the IPAe, its sensitive data or application code by physical (as opposed to logical) tampering means. This threat includes environmental stress, IC failure analysis, electrical probing, unexpected tearing, and side channels. That also includes the modification of the TOE runtime execution through alteration of the intended execution order of (set of) instructions through physical tampering techniques.

## 9.2 Consistency Rationale

The TOE of this PP-Module consists of a new element in the Application Layer, IPAe (Figure 20). No Base-PP TOE component is changed by this PP-Module. The TOE-external interfaces of this PP-Module are the three interfaces, ES9+, ES11 and ESipa, which do not exist in the Base-PP (Figure 21). No Base-PP interface is changed by this PP-Module. Also, the life-cycle of the Base-PP TOE is not changed by this PP-Module. The union of the Security Problem Definition of this PP-Module (Section 9.4) and the Security Problem Definition of the Base-PP (Section 3) does not lead to a contradiction:

- This PP-Module only adds new assets to the existing assets of the Base-PP;
- This PP-Module only adds a new user (U.SM-DS) and a new subject (S.IPAe) to the existing ones of the Base-PP;
- This PP-Module only adds one new assumption (A.ACTORS-IPAe) to the existing assumptions of the Base-PP, and the new assumption is disjoint from the Base-PP assumption A.ACTORS because it only refers to the user U.SM- DS that does not exist in the Base-PP;
- This PP-Module only adds new threats to the existing threats of the Base-PP. Moreover, the new threats exclusively threaten the PP-Module assets, they do not refer to assets of the Base-PP.
- This PP-Module does not interact with assets defined in the Base-PP or vice versa.
The union of the Security Objectives of this PP-Module (Section 9.5) and the Security Objectives of the Base-PP (Section 4) does not lead to a contradiction:

V2.1 Page 138 of 172

- As it can be seen from the coverage table, Table 20, all Objectives from the PP- Module only cover the proper Threats of the PP-Module, and not the Threats of the Base-PP.
- The PP-Module Objectives only concern assets, subjects, and interfaces (ES9+, ES11, and ESipa) which are proper to the PP-Module, that is, they do not exist in the Base-PP.
Note that some Threats of the PP-Module are also covered by security objectives for the enviroment which already exist in the Base-PP, as can be seen from Table 20. The union of the SFRs for this PP-Module (Section 9.7) and the SFRs for the Base-PP (Section 6) do not lead to a contradiction:

- This PP-Module only defines a new SFP (IPAe information flow control), for the interfaces that do not exist in the Base-PP (ES9+, ES11, and ESipa).
- Although there are some PP-Module Objectives that also need Base-PP SFRs to be covered (Table 25), the PP-Module SFRs only cover PP-Module Objectives,
i.e. PP-Module SFRs are separate refinements of SFRs and do not override Base-PP SFRs.
- Moreover, Base-PP SFRs do not depend on PP-Module SFRs, as it can be seen from Table 10.
There are no new SARs stated for this PP-Module, since the Base-PP SARs suffice to cover all SFRs.

## 9.3 Conformance Claims

This Protection Profile module is conformant to Common Criteria 2022 release 1.

This Protection Profile is conformant to: -CC Part 1 [37], -CC Part 2 [38] (conformant), -CC Part 3 [39] (conformant), -CC Part 5 [40]. The assurance requirement of this Protection Profile module is EAL4 augmented. Augmentation results from the selection of: -ALC_DVS.2 Sufficiency of security measures, -AVA_VAN.5 Advanced methodical vulnerability analysis, The following assurance requirement augmentation is optional but suggested: - ALC_FLR.2 Flaw Reporting Procedures. ADV_ARC is refined to add a particular set of verifications on top of the existing requirement. This PP does not claim conformance to any other PP.

### 9.3.1 Conformance Claims to this PP

This Protection Profile module requires demonstrable conformance (as defined in [37]) of any ST or PP claiming conformance to this PP.

V2.1 Page 139 of 172

## 9.4 Security Problem Definition

### 9.4.1 Assets

Assets are security-relevant elements to be directly protected by the TOE. They are divided into two groups. The first one contains the data created by and for the user (User data) and the second one includes the data created by and for the TOE (TSF data). For each asset it is specified the kind of risks they run.

Note that, while assets listed in the underlying Runtime Environment are not included in this Protection Profile, the ST writer shall still take into account every asset of [1].

#### 9.4.1.1 User data

### IPAe does not handle user data.

#### 9.4.1.2 TSF data

### The TSF data includes:

- TSF code of the IPAe, ensuring the protection of Profile data. <u>TSF Code</u>
### D.IPAe_TSF_CODE

IPAe code is an assets that has to be protected from unauthorized disclosure and modification. Knowledge of this code may allow bypassing the TSF. This concerns logical attacks at runtime in order to gain a read access to executable code, typically by executing an application that tries to read the memory area where a piece of code is stored *Application Note 72:* o this does not include applications within the MNO-SD, which are part of the user data (Profile applications); o the notion of unauthorized disclosure and modification is the same as used in [1].

<u>Management data</u>

### D.IPAe_DEVICE_INFO

This asset includes the security-sensitive elements of Device Information data, such as the device type allocation code (TAC) or the device capabilities (ex. support for updating of certificate revocation lists (CRLs)), that is provided to the eUICC by the IPAe. To be protected from unauthorized modification.

<u>Keys</u>

### D.IPAe_KEYS

This asset contains the secret keys (corresponding to the asset D.SECRETS of

V2.1 Page 140 of 172

Base-PP) used by the IPAe to perform platform management functions: o session keys for the TLS connection (version 1.2 or greater) of IPAe to SM- DP+ along the interface ES9+; o session keys for the TLS connection (version 1.2 or greater) of IPAe to SM-DS along the interface ES11. o session keys for the TLS or DTLS connection (version 1.2 or 1.3) of IPAe to eIM along the interface ESipa. All of these assets are to be protected from unauthorised disclosure and modification.

### 9.4.2 Users / Subjects

This section distinguishes between:

- users, which are entities external to the TOE that may access its services or interfaces;
- subjects, which are specific parts of the TOE performing specific operations. The subjects are subparts of the asset D.TSF_CODE.
All users and subjects are roles for the remainder of this PP.

#### 9.4.2.1 Users

### U.SM-DS, U.SM-DP+, U.EIM

As defied in section 3.2.1.

#### 9.4.2.2 Subjects

### S.IPAe

The IPAe is a functional element within the TOE that provides profile download and discovery services features.

### 9.4.3 Threats

#### 9.4.3.1 Unauthorized platform management

### T.PLATFORM-MNG-INTERCEPTION-IPAe

An attacker alters or eavesdrops the transmission between the SM-DP+, SM-DS and eIM and the IPAe on respective interfaces ES9+, ES11 and ESipa, in order to compromise the platform management process: o the delivery and the binding of a Profile Package for the eUICC; o or, the event retrieval process between the IPAe and an SM-DS (Alternative SM-DS or Root SM-DS). o or, the retrieval of profiles from the eIM, o or, delivery of Notifications. NOTE: the attacker may be an on-card application intercepting transmissions to the IPAe, or an off-card actor intercepting OTA transmissions or interface between the eUICC and the Device.

V2.1 Page 141 of 172

### Directly threatened assets: D.IPAe_KEYS.

### T.UNAUTHORIZED-PLATFORM-MNG-IPAe

An on-card application: o modifies or discloses IPAe data; o executes or modifies operations from IPAe. In particular, the following cases could happen: o the Device Information could be modified before being sent to the eUICC causing:

- a failure of the eligibility check for a Profile, or
- a downgrade of security parameters, such as indicating that the Device does not support certificate revocation lists (CRLs).
Such a threat typically includes for example: o direct access to fields or methods of the Java Card objects o exploitation of the APDU buffer and global byte array Directly threatens the assets: D.IPAe_TSF_CODE.

**T.PROFILE-MNG-ELIGIBILITY-IPAe** An attacker alters the Device Information when provided from the IPAe to the eUICC, in order to compromise the eligibility of the eUICC, for example: o obtain an unauthorized profile by modifying the Device Info. NOTE: the attacker may be an on-card application intercepting transmissions to the security domains. Directly threatens the assets: D.IPAe_TSF_CODE, D.IPAe_DEVICE_INFO.
#### 9.4.3.2 Second level threats

### T.LOGICAL-ATTACK-IPAe

An on-card malicious application bypasses the Platform security measures by logical means, in order to disclose or modify sensitive data when they are processed by the IPAe. An example of such a threat would consist of using buffer overflows to access confidential data manipulated by native libraries. This threat also includes cases of unauthorized code execution by applications. Directly threatens the asset: D.IPAe_TSF_CODE, D.IPAe_DEVICE_INFO,

D.IPAe_IPAe_KEYS.
### T.PHYSICAL-ATTACK-IPAe

An off-card actor discloses or modifies the design of the IPAe, its sensitive data or application code by physical (as opposed to logical) tampering means. This threat includes environmental stress, IC failure analysis, electrical probing, unexpected tearing, and side channels. That also includes the modification of the TOE runtime execution through alteration of the intended execution order of (set of) instructions through physical tampering techniques. The off-card actor has high attack potential. The off-card actor may be any actor using the external interfaces of the eUICC, whether they are intended to be used or not. Directly threatens the assets: D.IPAe_TSF_CODE, D.IPAe_DEVICE_INFO,

D.IPAe_IPAe_KEYS
V2.1 Page 142 of 172

### 9.4.4 Assumptions

### A.ACTORS-IPAe

SM-DP+, SM-DS and eIM are actors of the infrastructure that securely manage their own credentials and otherwise sensitive data. More precisely, SM-DP+ and SM-DS are accredited by the GSMA’s Security Accreditation Scheme for Subscription Management (SAS-SM). They secure the communication with the IPA (IPAd/IPAe) using TLS/DTLS, or equivalent, with server (e.g. SM-DP+, SM-DS) authentication. This assumption extends the Base-PP assumption A.ACTORS.

### 9.4.5 Organisational Security Policies

The PP Module doesn’t introduce any new OSPs compared to the Base-PP.

## 9.5 Security Objectives

### 9.5.1 Security Objectives for the TOE

#### 9.5.1.1 Platform support functions

### O.SECURE-CHANNELS-IPAe

The TOE shall maintain secure channels between o IPAe and SM-DP+. o IPAe and SM-DS. o IPAe and eIM. The TOE shall ensure at any time: o that incoming messages are properly provided unaltered to the IPAe; o that any response messages are properly returned to the off-card entity. Communications shall be protected from unauthorized disclosure, modification and replay. This protection mechanism shall rely on the communication protection measures provided by the Runtime Environment and the PRE/PPI (see O.PRE-PPI).

### O.INTERNAL-SECURE-CHANNELS-IPAe

The TOE ensures that the communication shared secrets transmitted from the ECASD to the IPAe are protected from unauthorized disclosure or modification. This protection mechanism shall rely on the communication protection measures provided by the Runtime Environment.

#### 9.5.1.2 Data protection

### O.DATA-CONFIDENTIALITY-IPAe

The TOE shall avoid unauthorised disclosure of the secret keys which are part of the keyset D.IPAe_KEYS. *Application Note 73:* Amongst the components of the TOE,

V2.1 Page 143 of 172

o PRE, PPI and Telecom Framework must protect the confidentiality of the sensitive data they process, while o applications must use the protection mechanisms provided by the Runtime Environment. This objective includes resistance to side channel attacks.

### O.DATA-INTEGRITY-IPAe

The TOE shall avoid unauthorised modification of the following data when managed or manipulated by the TOE: o Keys:

- D.IPAe_
KEYS

o Management data:

- D.IPAe_DEVICE_INFO.
### Application Note 74:

Amongst the components of the TOE, o PRE, PPI and Telecom Framework must protect the integrity of the sensitive data they process, while o applications must use the integrity protection mechanisms provided by the Runtime Environment.

### 9.5.2 Security Objectives for the Operational Environment

#### 9.5.2.1 Actors

### OE.SM-DP+

As defined in Base-PP. **OE.SM-DS**

As defined in Base-PP. **OE.EIM** As defined in Base-PP.

### 9.5.3 Security Objectives Rationale

#### 9.5.3.1 Threats

<u>Unauthorized platform management</u>

**T.PLATFORM-MNG-INTERCEPTION-IPAe** The SM-DP+ transmits Profiles (Bound Profile Packages) to the IPAe, the SM-DS transmits Events to the IPAe. Consequently, the TSF ensures: o Security of the transmission to the IPAe (O.SECURE-CHANNELS-IPAe and
O.INTERNAL-SECURE-CHANNELS-IPAe) by requiring authentication from SM-DP+ or SM-DS, and protecting the transmission from unauthorized disclosure, modification and replay; These secure channels rely upon the
V2.1 Page 144 of 172

underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM). OE.SM-DP+ and OE.SM-DS ensure that the credentials related to the secure channels will not be disclosed when used by off-card actors.

**T.UNAUTHORIZED-PLATFORM-MNG-IPAe** The on-card access control policy relies upon the underlying Runtime Environment, which ensures confidentiality and integrity of application data (OE.RE.DATA-CONFIDENTIALITY and OE.RE.DATA- INTEGRITY). In order to ensure the secure operation of the Application Firewall, the following objectives for the operational environment are also required: o compliance to security guidelines for applications (OE.APPLICATIONS).
**T.PROFILE-MNG-ELIGIBILITY-IPAe** Device Info, transmitted by the IPAe to the eUICC for signature, is used by the SM-DP+ to perform the Eligibility Check prior to allowing profile download onto the eUICC. Consequently, the TSF ensures: o Security of the transmission among the IPAe and other security domains of
the TOE (O.INTERNAL-SECURE-CHANNELS-IPAe) by protecting the transmission from unauthorized disclosure, modification and replay; These secure channel relies upon the underlying Runtime Environment, which protects the applications communications (OE.RE.SECURE-COMM). OE.SM-DP+ ensures that the credentials related to the secure channels will not be disclosed when used by off-card actors.

O.DATA-INTEGRITY-IPAe and OE.RE.DATA-INTEGRITY ensure that the integrity of Device Info and eUICCInfo2 is protected at the eUICC level. <u>Second level threats</u>
**T.LOGICAL-ATTACK-IPAe** This threat is covered by controlling the information flow between the IPAe security domain and the platform layer or any native/OS part of the TOE. As such it is covered: o by the APIs provided by the Runtime Environment (OE.RE.API); o by the APIs of the TSF (O.API). The API of IPAe shall ensure atomic transactions (OE.IC.SUPPORT). Whenever sensitive data of the TOE are processed by IPAe, confidentiality and integrity must be protected at all times by the Runtime Environment (OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA-INTEGRITY). However these sensitive data are also be processed by the Platform layer of the TOE, which are not protected by these mechanisms. Consequently, o the TOE itself must ensure the correct operation of the Platform layer (PRE, PPI, and Telecom Framework (O.OPERATE)), and o the Platform layer must protect the confidentiality and integrity of the sensitive data it processes, while applications must use the protection mechanisms provided by the Runtime Environment (O.DATA-CONFIDENTIALITY,
O.DATA-INTEGRITY).
The following objectives for the operational environment are also required: o prevention of unauthorized code execution by IPAe (OE.RE.CODE-EXE), o compliance to security guidelines for applications (OE.APPLICATIONS).

V2.1 Page 145 of 172

**T.PHYSICAL-ATTACK-IPAe** This threat is countered mainly by physical protections which rely on the underlying Platform and are therefore an environmental issue. The security objectives OE.IC.SUPPORT and OE.IC.RECOVERY protect sensitive assets of the Platform against loss of integrity and confidentiality and especially ensure the TSFs cannot be bypassed or altered. In particular, the security objective OE.IC.SUPPORT provides functionality to ensure atomicity of sensitive operations, secure low level access control and protection against bypassing of the security features of the TOE. In particular, it explicitly ensures the independent protection in integrity of the Platform data. Since the TOE cannot only rely on the IC protection measures, the TOE shall enforce any necessary mechanism to ensure resistance against side channels (O.DATA- CONFIDENTIALITY-IPAe). For the same reason, the Runtime Environment (to which Java Card System can be an implementation) security architecture must cover side channels (OE.RE.DATA-CONFIDENTIALITY).
#### 9.5.3.2 Assumptions

**A.ACTORS-IPAe** This assumption is upheld by objective OE.SM-DS, OE.SM-DP+ and OE.EIM which ensures that credentials and otherwise sensitive data will be managed correctly by this actor of the infrastructure.
#### 9.5.3.3 SPD and Security Objectives

|Threats|Security Objectives|Rationale|
|---|---|---|
|T.PLATFORM-MNG- INTERCEPTION- IPAe|OE.RE.SECURE-COMM, OE.SM-DS, O.SECURE- CHANNELS-IPAe, O.INTERNAL-SECURE- CHANNELS- IPAe|Section 9.5.3|
|T.UNAUTHORIZED- PLATFORM-MNG- IPAe|OE.APPLICATIONS, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY|Section 9.5.3|
|T.PROFILE-MNG- ELIGIBILITY-IPAe|OE.RE.SECURE-COMM, O.INTERNAL-SECURE- CHANNELS-IPAe, O.DATA-INTEGRITY-IPAe, OE.SM-DP+, OE.RE.DATA-INTEGRITY|Section 9.5.3|
|T.LOGICAL- ATTACK- IPAe|O.OPERATE, O.API, OE.RE.API, OE.RE.CODE- EXE, OE.APPLICATIONS, O.DATA- CONFIDENTIALITY- IPAe, O.DATA-INTEGRITY- IPAe, OE.IC.SUPPORT, OE.RE.DATA- CONFIDENTIALITY, OE.RE.DATA- INTEGRITY|Section 9.5.3|
|T.PHYSICAL- ATTACK- IPAe|O.DATA-CONFIDENTIALITY-IPAe, OE.IC.SUPPORT, OE.IC.RECOVERY, OE.RE.DATA-CONFIDENTIALITY|Section 9.5.3|

**Table 20 Threats and Security Objectives-Coverage**

**Table 21 Void**

### Assumptions Security Objectives for the Rationale

### Operational Environment

A.ACTORS-IPAe OE.SM-DS, OE.SM-DP+, OE.EIM Section 9.5.3
V2.1 Page 146 of 172

|||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile|Non-confidential|
|---|---|---|---|
||||Table 22 Assumptions and Security Objectives for the Operational Environment – Coverage Table 23 Void|
|9.6||Extended Requirements||
|9.6.1||Void||
|9.7|was used.|Security Requirements Some Security Functional Requirements have been refined. The refinements are a requirement, and, thus, further restricts a requirement. These refinements are word “Refinement”. The selection operation is used to select one or more options provided by the CC in with an indication that a selection is to be made [selection:] and are italicised. The assignment operation is used to assign a specific value to an unspecified parameter, such as the length of a password. Assignments having been made by the [assignment:] and are italicised. the SFR FIA_UID.1/IPAe). Iteration is denoted by showing a slash “/”, and the iteration indicator after the component identifier.|In order to define the Security Functional Requirements, Part 2 of the Common Criteria described below the associated SFR. The refinement operation is used to add detail to interpretation refinement, and are described as an extra paragraph, starting with the stating a requirement. Selections having been made by the PP author are denoted as underlined text. Selections to be filled in by the ST author appear in square brackets PP author are denoted by showing as bold text. Assignments to be filled in by the ST author appear in square brackets with an indication that an assignment is to be made In some other cases the assignment made by the PP authors defines an assignment to be performed by the ST author. Thus this text is both bold and italicized (see for example The iteration operation is used when a component is repeated with varying operations.|
|9.7.1||Security Functional Requirements||
|9.7.1.1|•|Introduction This Protection Profile module defines the following security policy: IPAe information flow control SFP.|All roles used in the security policy are defined either as users or subjects in sections 3.2|
|and||part of the TOE. This PP-Module only refers to remote users (U.EIM, U.SM-DS and U.SM-DP+). IPAe information flow control SFP|9.4.2. A role is defined as a user if it does not belong to the TOE, or as a subject if it is a|
|V2.1|||Page 147 of 172|

|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile||Non-confidential|
|---|---|---|
||Security attributes used in SFRs for the IPAe module||
|9.7.1.2 This package describes the identification and authentication measures of the TOE: The TOE must:|Identification and authentication||
|•|identify the remote user U.SM-DS by its SM-DS OID.||
|• The TOE must:|Identify the remote user U.EIM by its eIM ID||
|•|authenticate U.SM-DS using CERT.DSauth.ECDSA.||
|• The TOE shall bind the off-card and on-card users to internal subjects:|authenticate U.EIM using CERT.EIM.ECDSA.||
|V2.1||Page 148 of 172|

**Figure 24 IPAe Information flow control SFP**

|Security attribute|Details|Relationship to assets|
|---|---|---|
|IPAe session keys (D.IPAe_KEYS)|The session keys for the TLS connection (version 1.2 or greater) between IPAe and SM-DP+, SM-DS, and eIM.|This asset is described in section 9.4.1.2.|
|CERT.DS.TL S CERT.DP.TL S CERT.EIM.T LS|Certificates of U.SM-DS, U.SM-DP+, and U.EIM that are used by the TOE to authenticate this user. These certificates are issued by the eSIM CA or a Public CA. The TOE can verify this certificate using the eSIM CA or a Public CA public key.|These attributes are not assets of this Protection Profile. The eSIM CA public key is described as the asset D.PK.CI.ECDSA in section 3.1.2.3 Identity management data.|

**Table 24 Definition of the security attributes of IPAe module**

- U.SM-DP+ is bound to S.IPAe,
- U.SM-DS is bound to S.IPAe.
- U.EIM is bound to S.IPAe.
The TOE shall eventually provide a means to prove its identity to off-card users.

### FIA_UID.1/IPAe Timing of identification

**FIA_UID.1.1/IPAe** The TSF shall allow o **application selection** o **requesting data that identifies the eUICC** o **[assignment: *list of additional TSF mediated actions*].** on behalf of the user to be performed before the user is identified.

**FIA_UID.1.2/IPAe** The TSF shall require each user to be successfully identified before allowing any other TSF-mediated actions on behalf of that user.

### Application Note 75:

This SFR is related to the identification of the following external (remote) user of the TOE:

- U.SM-DP+
- U.SM-DS
- U.EIM
Application selection is authorized before identification since it may be required to provide the identification of the eUICC to the remote user.

### FIA_UAU.1/IPAe Timing of authentication

**FIA_UAU.1.1/IPAe** The TSF shall allow o **application selection** o **requesting data that identifies the eUICC** o **user identification** o **[assignment: *list of additional TSF mediated actions*]** on behalf of the user to be performed before the user is authenticated.

**FIA_UAU.1.2/IPAe** The TSF shall require each user to be successfully authenticated before allowing any other TSF-mediated actions on behalf of that user.

*Application Note 76:* This SFR is related to the authentication of the following external (remote) user of the TOE:

- U.SM-DP+
- U.SM-DS
- U.EIM
V2.1 Page 149 of 172

As the cryptographic mechanisms used for the authentication may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFRs.

The ST writer shall add FCS_COP.1 requirements to include the requirements stated by [36]:

- A U.SM-DP+ must be authenticated by verifying its ECDSA signature, using the public key included in its certificates (CERT.DPauth.ECDSA, CERT.DPpb.ECDSA and CERT.DP.TLS), as well as the public key of the CI (D.PK.CI.ECDSA).
- A U.SM-DS must be authenticated by verifying its ECDSA signature, using the public keys included in its certificates (CERT.DSauth.ECDSA and CERT.DS.TLS), as well as the public key of the eSIM CA (D.PK.CI.ECDSA).A U.EIM must be authenticated by verifying its ECDSA signature, using the public keys included in its certificates (CERT.EIM.ECDSA, and CERT.EIM.TLS).
### FIA_USB.1/IPAe User-subject binding

**FIA_USB.1.1/IPAe** The TSF shall associate the following user security attributes with subjects acting on the behalf of that user: o **SM-DP+ OID is associated to S.IPAe, acting on behalf of U.SM-DP+** o **SM-DS OID is associated to S.IPAe, acting on behalf of U.SM-DS.** o **eIM ID is associated to S.IPAe, acting on behalf of U.EIM.**

**FIA_USB.1.2/IPAe** The TSF shall enforce the following rules on the initial association of user security attributes with subjects acting on the behalf of users: o **Initial association of SM-DP+ OID requires U.SM-** **DP+ to be authenticated via "CERT.DPauth.ECDSA"** o **Initial association of SM-DS OID requires U.SM-DS to be authenticated** **via "CERT.DSauth.ECDSA".** o **Initial association of eIM ID requires U.EIM to be authenticated via** **“CERT.EIM.ECDSA”.**

**FIA_USB.1.3/IPAe** The TSF shall enforce the following rules governing changes to the user security attributes associated with subjects acting on the behalf of users: o **change of SM-DP+ OID requires U.SM-DP+ to be authenticated via** **"CERT.DPauth.ECDSA"** o **change of SM-DS OID requires U.SM-DS to be authenticated via** **"CERT.DSauth.ECDSA".** o **change of EIM ID requires U.EIM to be authenticated via** **“CERT.EIM.ECDSA”.**

### Application Note 77:

This SFR is related to the binding of external (remote) users to local subjects or users of the TOE:

- U.SM-DP+ binds to a subject (S.IPAe)
- U.SM-DS binds to a subject (S.IPAe)
V2.1 Page 150 of 172

- U.EIM binds to a subject (S.IPAe)
### FIA_UAU.4/IPAe Single-use authentication mechanisms

**FIA_UAU.4.1/IPAe** The TSF shall prevent reuse of authentication data related to **the** **authentication mechanism used to open a secure communication channel between the IPAe and**

o **U.SM-DP+** o **U.SM-DS** o **U.EIM**

### Application Note 78:

This SFR is related to the authentication of external (remote) users of the TOE:

- U.SM-DP+
- U.SM-DS
- U.EIM
### FIA_ATD.1/IPAe User attribute definition

**FIA_ATD.1.1/IPAe** The TSF shall maintain the following list of security attributes belonging to individual users: o **CERT.DP.TLS belonging to U.SM-DP+,** o **CERT.DS.TLS belonging to U.SM- DS,** o **CERT.EIM.TLS belonging to U.EIM.**

#### 9.7.1.3 Communication

This package describes how the TSF shall protect communications with external

users. The TSF shall enforce secure channels (FTP_ITC.1/IPAe and

FTP_ITC.2/IPAe):

- between U.SM-DP+ and S.IPAe
- between U.SM-DS and S.IPAe
- between U.EIM and S.IPAe
These secure channels are used to import commands and objects, thus requiring that these commands and objects are consistently interpreted by the TSF (FPT_TDC.1/IPAe).

These secure channels are established according to a security policy (*IPAe* *information flow control SFP* described in FDP_IFC.1/IPAe and FDP_IFF.1/IPAe). This policy specifically requires protection of the confidentiality (FDP_UCT.1/IPAe) and integrity (FDP_UIT.1/IPAe) of transmitted information.

The TSF must use cryptographic means to enforce this protection, and securely

V2.1 Page 151 of 172

manage the associated keysets:

- generation and deletion of D.IPAe_KEYS and certificates (FCS_CKM.1/SCP-SM, FCS_CKM.6/SCP-SM, FCS_CKM.2/SCP-MNO, FCS_CKM.6/SCP-MNO, FCS_CKM.1/IPAe and FCS_CKM.6/IPAe.
### FDP_IFC.1/IPAe Subset information flow control

**FDP_IFC.1.1/IPAe** The TSF shall enforce the **IPAe information flow control SFP** on o **users/subjects:**

- **U.SM-DP+ and S.IPAe**
- **U.SM-DS and S.IPAe**
- **U.EIM and S.IPAe**
o **information: transmission of commands**.

### FDP_IFF.1/IPAe Simple security attributes

**FDP_IFF.1.1/IPAe** The TSF shall enforce the **IPAe information flow control SFP** based on the following types of subject and information security attributes: o **users/subjects:**

- **U.SM-DP+ and S.IPAe, with security attribute D.IPAe_KEYS**
- **U.SM-DS and S.IPAe, with security attribute D.IPAe_KEYS**
- **U.EIM and S.IPAe, with security attribute D.IPAe_KEYS**
o **information: transmission of commands**.

**FDP_IFF.1.2/IPAe** The TSF shall permit an information flow between a controlled subject and controlled information via a controlled operation if the following rules hold: [assignment: *for each operation, the security attribute-based relationship that* *must hold between subject and information security attributes*].

**FDP_IFF.1.3/IPAe** The TSF shall enforce the [assignment: *additional information flow* *control SFP rules*].

**FDP_IFF.1.4/IPAe** The TSF shall explicitly authorise an information flow based on the following rules: [assignment: *rules, based on security attributes, that explicitly* *authorise information flows*].

**FDP_IFF.1.5/IPAe** The TSF shall explicitly deny an information flow based on the following rules: o **The TOE shall reject communication between U.SM-DP+ and S.IPAe if** **it is not performed in a TLS secure channel;** o **The TOE shall reject communication between U.SM-DS and S.IPAe if it** **is not performed in a TLS secure channel.** o **The TOE shall reject communication between U.EIM and S.IPAe if it is** **not performed in a TLS/DTLS (or equivalent) secure channel.**

### Application Note 79:

More details on the secure channels can be found in the following sections of SGP.32

V2.1 Page 152 of 172

[36]:

- For SM-DP+: Section 5.6
- For SM-DS: Section 5.10
- For eIM: Section 5.14
### FTP_ITC.1/IPAe Inter-TSF trusted channel

**FTP_ITC.1.1/IPAe** The TSF shall provide a communication channel between itself and another trusted IT product that is logically distinct from other communication channels and provides assured identification of its end points and protection of the channel data from modification or disclosure.

**FTP_ITC.1.2/IPAe** The TSF shall permit <u>another trusted IT product</u> to initiate communication via the trusted channel.

**FTP_ITC.1.3/IPAe** The TSF shall initiate communication via the trusted channel for [assignment: *list of functions for which a trusted channel is required*].

### Application Note 80:

As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [36]:

- The secure channels from the IPAe to eIM, SM-DP+ and SM-DS must be TLS with server authentication.
Related keys are generated on-card (D.IPAe_KEYS); see FCS_CKM.1/IPAe.

In terms of commands, the TSF shall permit remote actors to initiate communication via a trusted channel in the following cases:

- The TSF shall permit the IPAe to open a TLS secure channel to SM-DP+ and transmit the following operations: o ES9+.InitiateAuthentication o ES9+.GetBoundProfilePackage o ES9+.AuthenticateClient o ES9+.HandeNotification o ES9+.CancelSession o ES9+.ConfirmDeviceChange
- The TSF shall permit the IPAe to open a TLS secure channel to SM-DS and transmit the following operations: o ES11.InitiateAuthentication o ES11.AuthenticateClient o ES11.CheckEvent
- The TSF shall permite the IPAe to open a TLS/DTLS secure channel to eIM and
V2.1 Page 153 of 172

||||GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile transmit the following operations: o ESipa.InitiateAuthentication o ESipa.GetBoundProfilePackage o ESipa.AuthenticateClient o ESipa.HandleNotification o ESipa.CancelSession o ESipa.GetEimPackage o ESipa.TransferEimPackage o ESipa.ProvideEimPackageResult||Non-confidential|
|---|---|---|---|---|---|
|||FDP_ITC.2.1/IPAe FDP_ITC.2.2/IPAe imported user data. FDP_ITC.2.3/IPAe received. FDP_ITC.2.4/IPAe FDP_ITC.2.5/IPAe control rules|FDP_ITC.2/IPAe Import of user data with security attributes The TSF shall enforce the importing user data, controlled under the SFP, from outside of the TOE. unambiguous association between the security attributes and the user data imported user data is as intended by the source of the user data. controlled under the SFP from outside the TOE: [assignment:]. FPT_TDC.1/IPAe Inter-TSF basic TSF data consistency|IPAe information flow control SFP The TSF shall use the security attributes associated with the The TSF shall ensure that the protocol used provides for the The TSF shall ensure that interpretation of the security attributes of the The TSF shall enforce the following rules when importing user data|when additional importation|
|V2.1|listed below: •|FPT_TDC.1.1/IPAe o o FPT_TDC.1.2/IPAe applied by the TSF Application Note 81: o|Commands from U.SM-DP+, U.EIM and U.SM-DS Downloaded objects from U.SM-DP+ and U.EIM when shared between the TSF and another trusted IT product. The TSF shall use [assignment:] when interpreting the TSF data from The commands related to the SFRs FPT_TDC.1/IPAe, FDP_IFC.1/IPAe, SM-DP+ commands ES9+.InitiateAuthentication|The TSF shall provide the capability to consistently interpret list of interpretation rules to be FDP_IFF.1/IPAe and the Downloaded objects related to this SFR FPT_TDC.1/IPAe are|another trusted IT product. Page 154 of 172|

o ES9+.GetBoundProfilePackage o ES9+.AuthenticateClient o ES9+.HandeNotification o ES9+.CancelSession o ES9+.ConfirmDeviceChange

- eIM commands o ESipa.InitiateAuthentication o ESipa.GetBoundProfilePackage o ESipa.AuthenticateClient o ESipa.HandleNotification o ESipa.CancelSession o ESipa.GetEimPackage o ESipa.TransferEimPackage o ESipa.ProvideEimPackageResult
- Downloaded objects from SM-DP+ and eIM o Session keys o Bound Profile Package
- SM-DS commands o ES11.InitiateAuthentication o ES11.AuthenticateClient o ES11.CheckEvent
### FDP_UCT.1/IPAe Basic data exchange confidentiality

**FDP_UCT.1.1/IPAe** The TSF shall enforce the **IPAe information flow control SFP** to <u>receive</u> user data in a manner protected from unauthorised disclosure.

### Application Note 82:

This SFR is related to the protection of:

- Bound Profile Packages downloaded from SM-DP+ and eIM.
As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [36]: Confidentiality of communication must be addressed by the use of AES in CBC mode with a minimum key size of 128 bits.

Related keys are generated on-card (D.IPAe_KEYS); see FCS_CKM.1/IPAe for further details.

### FDP_UIT.1/IPAe Data exchange integrity

**FDP_UIT.1.1/IPAe** The TSF shall enforce the **IPAe information flow control SFP** to receive user data in a manner protected from <u>modification, deletion, insertion and</u> <u>replay</u> errors.

V2.1 Page 155 of 172

**FDP_UIT.1.2/IPAe** The TSF shall be able to determine on receipt of user data, whether <u>modification, deletion, insertion and replay</u> has occurred.

### Application Note 83:

This SFR is related to the protection of:

- Bound Profile Packages downloaded from SM-DP+ and eIM;
- Commands received from to SM-DP+, eIM and SM-DS.
As the cryptographic mechanisms used for the trusted channel may be provided by the underlying Platform, this PP does not include the corresponding FCS_COP.1 SFR. The ST writer shall add a FCS_COP.1 requirement to include the requirements stated by [36]: Integrity of communication must be addressed by the use of AES in CMAC mode with a minimum key size of 128 bits and a MAC length of 64 bits.

Related keys are generated on-card (D.IPAe_KEYS); see FCS_CKM.1/IPAe for further details.

### FCS_CKM.1/IPAe Cryptographic key generation

**FCS_CKM.1.1/IPAe** The TSF shall generate cryptographic keys in accordance with a specified cryptographic key generation algorithm **Elliptic Curve Key Agreement** **(ECKA)** and specified cryptographic key sizes **256** that meet the following *[**assignment**: **at*** ***least one elliptic curve referenced in SGP.32 [36]**].*

### Application Note 84:

This key generation mechanism is used to generate:

- D.IPAe_KEYS keys.
The Elliptic Curve cryptography used for this key agreement may be provided by the underlying Platform. Consequently this PP does not include the corresponding FCS_COP.1 SFR.

### FCS_CKM.6/IPAe Cryptographic key destruction

**FCS_CKM.6.1/IPAe** The TSF shall destroy **D.IPAe_KEYS** when [selection: *no longer* *needed, [assignment: other circumstances for key or keying material destruction*]]. **FCS_CKM.6.2/ IPAe** The TSF shall destroy cryptographic keys and keying material specified by FCS_CKM.6.1/IPAe in accordance with a specified cryptographic key destruction method [assignment: *cryptographic key destruction method*] that meets the following: [assignment: *list of standards*].

#### 9.7.1.4 Security management

V2.1 Page 156 of 172

||• o o o • o|Security management measures: (FMT_SMF.1/IPAe)|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile This package includes several supporting security functions: User data and TSF self-protection measures: TOE emanation (FPT_EMS.1/IPAe) protection from integrity errors (FDP_SDI.1/IPAe) residual data protection (FDP_RIP.1/IPAe)|Management of roles (FMT_SMR.1/IPAe) and function|Non-confidential|
|---|---|---|---|---|---|
|||FPT_EMS.1/IPAe TOE Emanation||||
||FPT_EMS.1.1/IPAe|user data as specified in <table>||The TSF shall ensure that the TOE does not emit emissions over its attack surface in such amount that these emissions enable access to TSF data and||
||ID 1 Application Note 86:|Emission [assignment: list of types of emissions] technology employed to implement the TOE. FDP_SDI.1/IPAe Stored data integrity monitoring|Attack surface Any timing of transitions of internal states, electromagnetic radiation due to internal (SPA), differential power analysis (DPA), timing attacks, and so on.|TSF data D.IPAe_KEYS The TOE shall prevent attacks against the secret data of the TOE where the attack is based on external observable physical phenomena of the TOE. Such attacks may be observable at the interfaces of the TOE or may originate from internal operation of the TOE or may originate from an attacker that varies the physical environment under which the TOE operates. The set of measurable physical phenomena is influenced by the Examples of measurable phenomena are variations in the power consumption, the operation, radio emission. Due to the heterogeneous nature of the technologies that may cause such emanations, evaluation against state-of-the-art attacks applicable to the technologies employed by the TOE is assumed. Examples of such attacks are, but are not limited to, evaluation of TOE's electromagnetic radiation, simple power analysis|User data [assignment: list of types of user data]|
|V2.1|FDP_SDI.1.1/IPAe the TSF for Refinement: o|integrity errors integrity- sensitive data protected against unauthorized modification: Management data|.|The TSF shall monitor user data stored in containers controlled by on all objects, based on the following attributes: The notion of integrity-sensitive data covers the following assets that require to be|Page 157 of 172|

- D.IPAe_DEVICE_INFO
o Keys

- D.IPAe_KEYS
### FDP_RIP.1/IPAe Subset residual information protection

**FDP_RIP.1.1/IPAe** The TSF shall ensure that any previous information content of a resource is made unavailable upon the <u>deallocation of the resource from and</u> <u>allocation of the resource to</u> the following objects: o **D.IPAe_KEYS.**

### FMT_SMF.1/IPAe Specification of Management Functions

**FMT_SMF.1.1/IPAe** The TSF shall be capable of performing the following management functions: [assignment: *list of management functions to be provided by the TSF*].

### FMT_SMR.1/IPAe Security roles

**FMT_SMR.1.1/IPAe** The TSF shall maintain the roles o **External users:**

- **U.SM-DS**
- **U.SM-DP+**
- **U.EIM**
o **Subjects:**

- **S.IPAe**.
**FMT_SMR.1.2/IPAe** The TSF shall be able to associate users with roles.

### Application Note 87:

The roles defined here correspond to the users and subjects defined in Section 3.2

### 9.7.2 Security Assurance Requirements

There are no new SARs stated for this PP-Module, since the Base-PP SARs suffice to cover all SFRs.

### 9.7.3 Security Requirements Rationale

#### 9.7.3.1 Objectives

<u>Security objectives for the TOE</u>

### Platform support functions

**O.SECURE-CHANNELS-IPAe** All SFRs relative to the ESipa, ES9+ and ES11
V2.1 Page 158 of 172

interfaces (FDP_IFC.1/IPAe, FDP_IFF.1/IPAe, FTP_ITC.1/IPAe, FDP_ITC.2/IPAe, FPT_TDC.1/IPAe, FDP_UCT.1/IPAe, FDP_UIT.1/IPAe, FCS_CKM.1/IPAe, FCS_CKM.6/IPAe) cover this security objective by enforcing the IPAe information flow control SFP that ensures that transmitted commands and data are protected from unauthorized disclosure and modification. Identification and authentication SFRs (FIA_UID.1IPAe, FIA_UAU.1/IPAe, FIA_USB.1/IPAe, FIA_UAU.4/IPAe) support this security objective by requiring authentication and identification from the distant eIM, SM-DP+ and SM-DS in order to establish these secure channels. FIA_ATD.1/IPAe, FIA_ATD.1/Base, FMT_MSA.1/CERT_KEYS and FMT_MSA.3 address the management of the security attributes used by the SFP. FMT_SMF.1/IPAe and FMT_SMR.1/IPAe support these SFRs by providing management of roles and management of functions.

**O.INTERNAL-SECURE-CHANNELS-IPAe** FPT_EMS.1/IPAe ensures that secret data stored or transmitted within the TOE shall not be disclosed in cases of side channel attacks. This includes in particular secrets (asset D.SECRETS) if transmitted between ECASD and IPAe.
FDP_SDI.1/IPAe ensures that the secrets cannot be modified during this transmission. FDP_RIP.1/IPAe ensures that the secrets cannot be recovered from deallocated resources.

#### 9.7.3.2 Data protection

**O.DATA-CONFIDENTIALITY-IPAe** FDP_UCT.1/IPAe addresses the reception of data from off-card actor. FPT_EMS.1/IPAe ensures that secret data stored or transmitted within the TOE shall not be disclosed in cases of side channel attacks. FDP_RIP.1/IPAe ensures that no residual confidential data is available.
**O.DATA-INTEGRITY-IPAe** FDP_UIT.1/IPAe addresses the reception of data from off-card actors. FDP_SDI.1/IPAe specifies the data that is monitored in case of an integrity breach.
#### 9.7.3.3 Rationale tables of Security Objectives and SFRs

|Security Objectives|Security Functional Requirements|Rationale|
|---|---|---|
|O.SECURE-|FMT_MSA.1/CERT_KEYS,|section|
|CHANNELS- IPAe|FMT_SMF.1/IPAe, FMT_SMR.1/IPAe, FIA_UID.1/IPAe, FIA_UAU.1/IPAe, FIA_USB.1/IPAe, FIA_UAU.4/IPAe, FIA_ATD.1/IPAe, FDP_IFF.1/IPAe, FTP_ITC.1/IPAe, FDP_ITC.2/IPAe, FPT_TDC.1/IPAe, FDP_UIT.1/IPAe, FCS_CKM.1/IPAe, FCS_CKM.6/IPAe, FDP_IFC.1/IPAe, FDP_UCT.1/IPAe, FIA_ATD.1/Base, FMT_MSA.3|9.7.3.1|

V2.1 Page 159 of 172

|O.INTERNAL- SECURE- CHANNELS-IPAe|FPT_EMS.1/IPAe, FDP_SDI.1/IPAe, FDP_RIP.1/IPAe|section 9.7.3.1|
|---|---|---|
|O.DATA- CONFIDENTIALITY- IPAe|FPT_EMS.1/IPAe, FDP_RIP.1/IPAe, FDP_UCT.1/IPAe|section 9.7.3.1|
|O.DATA-INTEGRITY-IPAe FDP_SDI.1/IPAe|, FDP_UIT.1/IPAe|section 9 .7.3.1|

**Table 25 Security Objectives and SFRs – Coverage**

**Table 26 Void**

#### 9.7.3.4 Dependencies

##### 9.7.3.4.1 SFRs Dependencies

|Requirements|CC Dependencies|Satisfied Dependencies|
|---|---|---|
|FIA_UID.1/IPAe|No Dependencies||
|FIA_UAU.1/IPAe|(FIA_UID.1)|FIA_UID.1/IPAe|
|FIA_USB.1/IPAe|(FIA_ATD.1)|FIA_ATD.1/IPAe|
|FIA_UAU.4/IPAe|No Dependencies||
|FIA_ATD.1/IPAe|No Dependencies||
|FDP_IFC.1/IPAe|(FDP_IFF.1)|FDP_IFF.1/IPAe|
|FDP_IFF.1/IPAe|(FDP_IFC.1) and (FMT_MSA.3)|FMT_MSA.3, FDP_IFC.1/IPAe|
|FTP_ITC.1/IPAe|No Dependencies||
|FDP_ITC.2/IPAe|(FDP_ACC.1 or FDP_IFC.1) and (FPT_TDC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/IPAe, FTP_ITC.1/IPAe, FPT_TDC.1/IPAe|
|FPT_TDC.1/IPAe|No Dependencies||
|FDP_UCT.1/IPAe|(FDP_ACC.1 or FDP_IFC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/IPAe, FTP_ITC.1/IPAe|
|FDP_UIT.1/IPAe|(FDP_ACC.1 or FDP_IFC.1) and (FTP_ITC.1 or FTP_TRP.1)|FDP_IFC.1/IPAe, FTP_ITC.1/IPAe|

V2.1 Page 160 of 172

Non-confidential

|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile|||
|---|---|---|
|FCS_CKM.1/IPAe|(FCS_CKM.2 or FCS_CKM.5 or|FCS_COP.1 {Either by composition or claim in ST}|
||FCS_COP.1) and|FCS_CKM.6/IPAe FCS_RNG.1|

(FCS_RBG.1 or FCS_RNG.1) and (FCS_CKM.6)

FCS_CKM.6/IPAe (FCS_CKM.1 <u>FDP_ITC.2/IPAe</u> or FDP_ITC.1 or FDP_ITC.2) or FCS_CKM.5)

|FPT_EMS.1/IPAe|No Dependencies|
|---|---|
|FDP_SDI.1/IPAe|No Dependencies|
|FDP_RIP.1/IPAe|No Dependencies|
|FMT_SMF.1/IPAe|No Dependencies|
|FMT_SMR.1/IPAe|(FIA_UID.1)|

<u>FIA_UID.1/IPAe</u>

**Table 27 SFRs Dependencies**

### <u>Rationale for the exclusion of Dependencies</u>

**The dependency FCS_CKM.2 or FCS_COP.1 of FCS_CKM.1/IPAe may be discarded.** The dependency to FCS_COP.1 may be discarded if the TOE uses the cryptographic libraries provided by its underlying Platform. Otherwise, the TOE must implement FCS_COP and the ST satisfy this dependency.

##### 9.7.3.4.2 SAR Dependencies

The module does not add new SARs compared to the Base-PP, therefore no additional dependencies are introduced.

# 10 IPAe PP-configuration

## 10.1 Introduction

### 10.1.1 Reference

**Title**: IPAe Configuration for eUICC for IoT Devices Protection Profile **Author**: GSMA **Editor**: GSMA **Reference:** SGP.25.Base+IPAe **Version**: 2.1 **CC Version**: CC:2022 release 1

V2.1 Page 161 of 172

**Assurance Level**: EAL4 augmented with ALC_DVS.2 and AVA_VAN.5 **General Status**: Complete **Keywords**: eUICC, IoT Devices, Remote SIM Provisioning

### 10.1.2 TOE Overview

The scope of this PP-Configuration is to describe the security functionality for for the Base PP and the embedded IoT Profile Assistant (IPAe). For details in respect to usage and security features, please refer to section 1.2.2 and 9.1.3.

For details in respect to “Non-TOE HW/SW/FW Available to the TOE” please refer to section

9.1.3.3.
#### 10.1.2.1 TOE type

The TOE type of this PP-Configuration is software.

## 10.2 Components statement

This PP-Configuration is identified as: *IPAe Configuration for eUICC for IoT Devices* *Protection Profile*, version 2.1 and defined in the current section 10. This configuration has one single Base-PP: *eUICC for Consumer and IoT Devices* *Protection Profile*, version 2.1 and defined in the current document’s sections 1 to 6. This configuration consists of the Base-PP together with the PP-Module *IPAe Module* *for eUICC for IoT Devices Protection Profile*, version 2.1 and defined in the current document’s section 9. The TOE type defined in the base PP is software, the PP module also defines the TOE type as software. Therefore the resulting TOE type is also software.

## 10.3 Conformance statement

This Protection Profile configuration is conformant to Common Criteria 2022 release 1. This Protection Profile is conformant to: -CC Part 2 [38] (conformant), -CC Part 3 [39] (conformant), -CC Part 5 [40].

This Protection Profile requires demonstrable conformance (as defined in [37]) of any ST or PP claiming conformance to this PP Configuration.

## 10.4 SAR statement

The assurance requirement of this Protection Profile is EAL4 augmented. Augmentation results from the selection of: -ALC_DVS.2 Sufficiency of security measures, and

V2.1 Page 162 of 172

-AVA_VAN.5 Advanced methodical vulnerability analysis.

ADV_ARC.1 is refined to add a particular set of verifications on top of the existing requirement. The following assurance requirement augmentation is optional but suggested: - ALC_FLR.2 Flaw Reporting Procedures.

The base PP and the PP configuration require the same assurance package. Therefore, the protection of all assets is evaluated according the same assurance level.

## 10.5 Consistency Rationale

This PP-Configuration consists of a single PP-Module and its single Base-PP, as it is described in the previous section. Therefore, the consistency rationale provided in the PP- Module is also valid for this PP-configuration. As it is described in the previous section, the TOE type defined in the Base-PP and PP- Module is the same, and therefore consistent.

V2.1 Page 163 of 172

# 11 Dual LPAe and IPAe PP-configuration

### 11.1.1 Introduction

### 11.1.2 Reference

**Title**: LPAe and IPAe Configuration for eUICC for dual Consumer and IoT Devices Protection Profile

### Author: GSMA

### Editor: GSMA

### Reference: SGP.25.Base+LPAe+IPAe

### Version: 2.1

### CC Version: CC:2022 release 1

**Assurance Level**: EAL4 augmented with ALC_DVS.2 and AVA_VAN.5

### General Status: Complete

**Keywords**: eUICC, Dual Consumer and IoT Devices, Remote SIM Provisioning

### 11.1.3 TOE Overview

The scope of this PP-Configuration is to describe the security functionality for the Base PP and the embedded Local Profile Assistant (LPAe) and the embedded IoT Profile Assistant (IPAe). For details in respect to usage and security features, please refer to section 1.2.2, 7.1.3 and 9.1.3.

For details in respect to “Non-TOE HW/SW/FW Available to the TOE” please refer to section 7.1.3.3 and 9.1.3.3.

#### 11.1.3.1 TOE type

The TOE type of this PP-Configuration is software.

## 11.2 Components statement

This PP-Configuration is identified as: LPAe and IPAe Configuration for eUICC for dual Consumer and IoT Devices Protection Profile, version 2.1 and defined in the current section 7 and 9.

This configuration has one single Base-PP: eUICC for Consumer and IoT Devices Protection Profile, version 2.1 and defined in the current document’s sections 1 to 6.

This configuration consists of the Base-PP together with:

-PP-Module LPAe Module for eUICC for Consumer Devices Protection Profile, version 2.1 and defined in the current document’s section 7.

V2.1 Page 164 of 172

-PP-Module IPAe Module for eUICC for IoT Devices Protection Profile, version 2.1 and defined in the current document’s section 9.

## 11.3 Conformance statement

This Protection Profile configuration is conformant to Common Criteria 2022 release 1.

### This Protection Profile is conformant to:

-CC Part 1 [37], -CC Part 2 [38] (conformant), -CC Part 3 [39] (conformant),

-CC Part 5 [40].

This Protection Profile requires demonstrable conformance (as defined in [37]) of any ST or PP claiming conformance to this PP Configuration.

The assurance requirement of this Protection Profile module is EAL4 augmented. Augmentation results from the selection of: -ALC_DVS.2 Sufficiency of security measures, -AVA_VAN.5 Advanced methodical vulnerability analysis,

The following assurance requirement augmentation is optional but suggested: - ALC_FLR.2 Flaw Reporting Procedures. ADV_ARC is refined to add a particular set of verifications on top of the existing requirement. This PP does not claim conformance to any other PP.

## 11.4 SAR statement

The assurance requirement of this Protection Profile is EAL4 augmented. Augmentation results from the selection of:

-ALC_DVS.2 Sufficiency of security measures, and

-AVA_VAN.5 Advanced methodical vulnerability analysis.

ADV_ARC.1 is refined to add a particular set of verifications on top of the existing requirement.

The following assurance requirement augmentation is optional but suggested:

-ALC_FLR.2 Flaw Reporting Procedures.

The base PP and the PP configuration require the same assurance package. Therefore, the protection of all assets is evaluated according the same assurance level.

V2.1 Page 165 of 172

## 11.5 Consistency Rationale

This PP-Configuration consists of two PP-Modules and a single Base-PP as it is described in the previous section. The consistency between each PP-Module and the Base-PP is already provided in the consistency rationale provided in the correspondent PP-Modules. Regarding the consistency rationale between the two PP-Modules together with the PP- Module. No Base-PP TOE component is changed by these two PP-Modules. The same TOE type defined in the Base-PP and the two PP-Modules is software. Also, the life-cycle of the Base-PP TOE is not changed by this PP-Module. The union of the Security Problem Definition of the two PP-Module and the Security Problem Definition of the Base-PP does not lead to a contradiction:

- The two PP-Modules only adds new assets to the existing assets of the Base-PP; The assets of the two PP-Modules are separately covering the different LPAe and IPAe functionalities, but without contraditction.
- The two PP-Modules only add one new subject respectively which are not in in contradiction (S.IPAe and S.LPAe);
- The two PP-Modules only adds one new assumption respectively (A.ACTORS- LPAe and A.ACTORS-IPAe) to the existing assumptions of the Base-PP. These two assumptions are extending the A.ACTORS assumption from the base PP and are not in contradiction between each other.
- The two PP-Modules only add new threats to the existing threats of the Base-PP. The new threats exclusively threaten their own PP-Module assets and they do not refer to assets of the other PP-Module.
The union of the Security Objectives of the two PP-Modules do not lead to a contradiction:

- As it can be seen from the coverage table, Table 12 and 20, all Objectives from the PP-Modules only cover the proper Threats coming from the same PP- Module, and not the Threats of the other PP-Module.
- The two PP-Modules Objectives only concern assets which are proper to the PP-Module itself.
Note that some Threats of the PP-Modules are also covered by security objectives for the enviroment which already exist in the Base-PP, as can be seen from Table 12 and

Table 20.

The union of the SFRs for the two PP-Modules do not lead to a contradiction:

- The two PP-Modules only define a new SFP respectively (LPAe information flow control and IPAe information flow control). There are interfaces used in boh (ES9+, ES11), but the single subject used by each SFP is the one defined in the same PP-Module.
- Although there are some PP-Module Objectives that also need Base-PP SFRs to be covered (Table 17 and 25), the PP-Module SFRs only cover its own PP- Module Objectives,
i.e. PP-Module SFRs are separate refinements of SFRs and do not override the other PP-Module SFRs.
- Moreover, the two PP-Modules SFRs do not depend on the other PP-Module SFRs, as it can be seen from Table 19 and 27.
V2.1 Page 166 of 172

There are no new SARs stated for the two PP-Modules, since the Base-PP SARs suffice to <u>cover all SFRs in both PP-Modules.</u>

V2.1 Page 167 of 172

|A.1 capability A.2 A.2.1|Scope Assets|Annex A Security Problem Definition (SPD)|GSMA SGP.25 eUICC for Consumer and IoT Devices Protection Profile PP Module OS Update This PP-Module addresses the security requirements related to the eUICC OS Update|Non-confidential|
|---|---|---|---|---|
||D.UPDATE_IMAGE|information.|separate bootloader It is sent to the TOE. It has to be protected from unauthorized disclosure and modification. Is also referred to as Additional Code|Can be an update for the OS, as a patch or a complete OS replacement, or It possibly includes executable code, configuration data and/or image type|
||D.TOE_IDENTIFIER|modification.||Identification data to identify the TOE. To be protected from unauthorized|
|D.OS-|UPDATE_KEY(S)||and modification.|Key(s) used for OS Update. To be protected from unauthorized disclosure|
|A.2.2|Application Note 88:|Security Aspects|The Update Image should follow the rules defined in SGP.24 [29] in respect to compliance and certification.||
||SA.CONFID-UPDATE-IMAGE||Confidentiality of Update Image|The update image must be kept confidential. This concerns the non disclosure of the update image in the transit to the eUICC.|
||SA.INTEG-UPDATE-IMAGE||Integrity of Update Image the eUICC.|The update image must be protected against unauthorized modification. This concerns the modification of the image in transit to|
|A.2.3|Threats||||
||T.CONFID-UPDATE- IMAGE.LOAD||Confidentiality of Update Image – Load installation. See SA.CONFID-UPDATE-IMAGE for details. Directly threatened asset(s): D.UPDATE_IMAGE, TSF_Data|The attacker discloses (part of) the image used to update the TOE in the field while the image (Additional Code) is transmitted to the eUICC for|
||T.INTEG-UPDATE- IMAGE.LOAD||Integrity of update Image -Load||
|V2.1||||Page 168 of 172|

|||The attacker modifies (part of) the image used to update the TOE in the field while the image (Additional Code) is transmitted to the card for installation. See SA.INTEG-UPDATE-IMAGE for details. Directly threatened asset(s): D.UPDATE_IMAGE, TSF_Data|
|---|---|---|
|T.UNAUTH-UPDATE- IMAGE.LOAD||Load an unauthorized update The attacker tries to upload an unauthorized update image. See SA.INTEG-UPDATEIMAGE for details. Directly threatened asset(s): D.UPDATE_IMAGE, TSF_Data|
|T.INTERRUPT_OSU||OS Update procedure interrupted The attacker tries to interrupt the OS update procedure (Load Phase through activation of Additional Code) leaving the TOE in a partially functional state. Directly threatened asset(s): D.TOE_IDENTIFIER, D.UPDATE_IMAGE, TSF_Data|
|A.2.4 Subjects|||
|S.OSU||OS Update provides secure functionality to update the TOE operating system with an image created by a trusted off-card entity (S.UpdateImageCreator)|
|S.UpdateImageCreator||The off-card Update Image Creator ensures that the confidentiality and integrity requirements are met.|
|A.3 Security Objectives A.3.1|Security Objectives for the TOE The following security objectives for the TOE are taken from [27].|This section describes the security objectives for the TOE for the OS Update module.|
|O.SECURE_LOAD_ACODE||Secure loading of the Additional Code The Loader of the Initial TOE shall check an evidence of authenticity and integrity of the loaded Additional Code. The Loader enforces that only the allowed version of the Additional Code can be loaded on the Initial TOE. The Loader shall forbid the loading of an Additional Code not intended to be assembled with the Initial TOE. During the Load Phase of an Additional Code, the TOE shall remain secure.|
|O.SECURE_AC_ACTIVATION||Secure activation of the Additional Code|

V2.1 Page 169 of 172

||fail secure.||Activation of the Additional Code and update of the Identification Data shall be performed at the same time in an Atomic way. All the operations needed for the code to be able to operate as in the Final TOE shall be completed before activation. If the Atomic Activation is successful, then the resulting product is the Final TOE, otherwise (in case of interruption or incident which prevents the forming of the Final TOE such as tearing, integrity violation, error case…), the Initial TOE shall remain in its initial state or|
|---|---|---|---|
|O.TOE_IDENTIFICATION|TOE. In addition, the following security objectives for the TOE are defined:||Secure identification of the TOE by the user The Identification Data identifies the Initial TOE and Additional Code. The TOE provides means to store Identification Data in its non-volatile memory and guarantees the integrity of these data. After Atomic Activation of the Additional Code, the Identification Data of the Final TOE allows identifications of Initial TOE and Additional Code. The user shall be able to uniquely identify Initial TOE and Additional Code(s) which are embedded in the Final|
|O.CONFID-UPDATE-IMAGE.LOAD|||The TOE shall ensure that the D.UPDATE_IMAGE transferred to the device is not disclosed during the installation.|
|O.AUTH-LOAD-UPDATE-IMAGE|||The TOE shall ensure that it is only possible to load an authorized image.|
|A.3.2 Update module.|Security Objectives for the Operational Environment||This section describes the security objectives for the Operatinal Environment for the OS|
|OE.CONFID_UPDATE_IMAGE.CREATE|||Confidentiality of Update Image – CREATE The off-card Update Image Creator ensures that the confidentiality and integrity requirements are met.|

### A.3.3 Security Objectives Rationale

For each of the defined threats, a rationale is given mapping the Security Objectives to the threat

V2.1 Page 170 of 172

### T.CONFID-UPDATE-IMAGE.LOAD

|O.CONFID- UPDATEIMAGE.LOAD|Counters the threat by ensuring the confidentiality of D.UPDATE_IMAGE during installing it on the TOE.|
|---|---|
|OE.CONFID-UPDATEIMAGE. CREATE T.INTEG-UPDATE-IMAGE.LOAD|Counters the threat by ensuring that the D.UPDATE_IMAGE is not transfered in plain and that the keys are kept secret.|
|O.SECURE_LOAD_ACODE T.UNAUTH-UPDATE-IMAGE.LOAD|Counters the threat directly by ensuring the authenticity and integrity of D.UPDATE_IMAGE.|
|O.SECURE_LOAD_ACODE|Counters the threat directly by ensuring that only authorized (allowed version) images can be installed.|
|O.AUTH-LOAD-UPDATE- IMAGE T.INTERRUPT_OSU|Counters the threat directly by ensuring that only authorized (allowed version) images can be loaded.|
|O.SECURE_LOAD_ACODE|Counters the threat directly by ensuring that the TOE remains in a secure state after interruption of the OS Update procedure (Load Phase).|
|O.TOE_IDENTIFICATION|Counters the threat directly by ensuring that D.TOE_IDENTIFICATION is only updated after successful OS Update procedure.|
|O.SECURE_AC_ACTIVATION|Counters the threat directly by ensuring that the update OS is only activated after successful (atomic) OS Update procedure.|

### Security Requirements

The ST author should select an appropriate set of SFRs to meet the specified security objectives. Examples of how this can be achieved may be referenced in the OS Update Addendum of GlobalPlatform Secure Element Protection Profile [28] or PP0084 [2] Package Loader.

V2.1 Page 171 of 172

# Annex B Annex B Document Management

## B.1 Document History

|Version|Date|Brief Description of Change|Approval Authority|Editor / Company|
|---|---|---|---|---|
|1.0|th 5 June 2018|First release of PRD|PSMC|GSMA (Editor)|
|2.0|19 December 2023|Second release of PRD including eSIM Consumer V3 and eSIM IoT V1 features|ISAG|GSMA (Editor)|
|2.1|3 February 2025|Minor change of PRD addressing Evaluation and certification comments|ISAG|GSMA (Editor)|

## B.2 Other Information

### Type Description

Document Owner eSIMG Editor / Company GSMA (Editor)

It is our intention to provide a quality product for your use. If you find any errors or omissions, please contact us with your comments. You may notify us at prd@gsma.com

Your comments or suggestions & questions are always welcome.

V2.1 Page 172 of 172
