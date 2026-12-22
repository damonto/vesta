GSMA Official Document SGP.24 - RSP Compliance Process V3.2.1

# RSP Compliance Process Version 3.2.1

# 28 July 2025

### Security Classification: Non-confidentialNon-confidential

Access to and distribution of this document is restricted to the persons permitted by the security classification. This document is subject to copyright protection. This document is to be used only for the purposes for which it has been supplied and information contained in it must not be disclosed or in any other way made available, in whole or in part, to persons other than those permitted under the security classification without the prior written approval of the Association.

### Copyright Notice

Copyright © 2025 GSM Association

### Disclaimer

The GSM Association (“Association”) makes no representation, warranty or undertaking (express or implied) with respect to and does not accept any responsibility for, and hereby disclaims liability for the accuracy or completeness or timeliness of the information contained in this document. The information contained in this document may be subject to change without prior notice.

### Compliance Notice

The information contain herein is in full compliance with the GSM Association’s antitrust compliance policy. This Permanent Reference Document is classified by GSMA as an Industry Specification, as such it has been developed and is maintained by GSMA in accordance with the provisions set out in GSMA AA.35 - Procedures for Industry Specifications.

V3.2.1 Page 1 of 26

|||GSM Association SGP.24 RSP Compliance Process|Non-confidential|
|---|---|---|---|
|||Table of Contents||
|1||Introduction|3|
||1.1|Overview|3|
||1.2|Scope|3|
||1.3|Intended Audience|3|
||1.4|Definition of Terms|3|
||1.5|Abbreviations|4|
||1.6|References|4|
||1.7|Conventions|5|
|2||Compliance Overview|5|
|3||Compliance Declarations Types|6|
||3.1 3.1.1 3.1.2 3.1.3|Compliance Maintenance New Declarations or Major Update Declarations Minor Updated Declarations Self-Assesment of eUICC Certified Products Updates Declarations|6 7 8 9|
||3.1.4 3.1.5 3.2|Product Withdrawal eUICC Fast Track Update Declaration eUICC Compliance Expiration|9 10 11|
|4|4.1|Compliance Requirements Site Security Requirements|11 11|
||4.1.1 4.1.2 4.2|Lapse of Compliance Specific Considerations for eUICC Product Security Requirements (eUICCs only)|12 12 13|
||4.2.1 4.2.2 4.3 4.3.1 4.3.2 4.3.3|Lapse of Compliance Security Recertification Functional Compliance Requirements Functional Compliance via Industry Partner Certification Schemes Functional Compliance via Vendor/ Third Party Implemented Test Plan or Third Party Test Tool Permitted Functional Compliance Re-testing|14 15 15 15 16 16|
|5|5.1|eSIM Digital Certificates (PKI) Specific Considerations for eUICC Certificates|17 17|
||Annex A|Declaration Templates|19|
||Annex B Annex C|VOID eSIM Certification Applicability (Normative)|19 19|
||Annex D|Document Management|20|
||D.1|Document History|20|
||D.2|Other Information|26|
||V3.2.1||Page 2 of 26|

GSM Association SGP.24 Non-confidential RSP Compliance Process

# 1 Introduction

## 1.1 Overview

This document describes the common set of compliance requirements by which Remote SIM Provisioning (eSIM) products can demonstrate and declare compliance with the GSMA Consumer eSIM Architecture and Technical PRDs; SGP.21 [1] and SGP.22 [2].

Specific requirements to declare compliance are described according to the eSIM product or service, and include the following:

- Functional compliance to GSMA’s Consumer eSIM PRDs,
- Product security; both platform (hardware) and specific eUICC security requirements,
- eUICC production site security, referencing GSMA’s SAS-UP audit scheme
- Subscription Management server site security, referencing GSMA’s SAS-SM audit scheme
eSIM compliance is an eligibility pre-requisite for the issuance of the X.509 PKI certificates used in Consumer eSIM authentication to eUICC manufacturers and subscription management service providers.

This version of SGP.24, including its associated annexes, supersedes previous versions, as detailed in Annex C.

## 1.2 Scope

The requirements within this document are applicable to the following Products:

1. Devices supporting an LPA in the device (LPAd) or LPA in the eUICC (LPAe)
2. eUICC, with or without an LPA
3. SM-DP+ and SM-DS providing a Subscription Management service
## 1.3 Intended Audience

Consumer eSIM product vendors, telecom service providers, test and certification bodies, and other industry organisations working in the area of eSIM.

## <u>1.4 Definition of Terms</u>

### Term Description

As defined in RFC.5280 [9] or GlobalPlatform specifications Identifies its issuing certification authority

|Digital Certificate (Public|Names or identifies the subscriber of the certificate|
|---|---|
|Key)|Contains the subscriber’s public key Identifies its operational period Is digitally signed by the issuing certification authority.|
|eSIM|As defined in SGP.21 [1].|
|eUICC|As defined in SGP.21 [1].|
|Evidence Documentation V3.2.1|Evidence of product compliance to the requirements detailed within this document.|

RSP Compliance Process

|Term|||Description|
|---|---|---|---|
||Field-Test eUICC eSIM Product eSIM Product Vendor||A pre-production eUICC whose functional or security certifications are not yet completed by the EUM. eUICC, Field-Test eUICC, SM-DP+ (Subscription Manager Data Preparation), SM-DS (Subscription Manager Discovery Services) and Devices that are designed to support the GSMA defined Remote SIM Provisioning feature. The manufacturer or service provider of an eSIM Product|
||Tamper Resistant Element||As defined in SGP.21 [1].|
||Type Allocation Code||Initial eight-digit portion of the 15-digit IMEI used in 3GPP mobile devices|
|1.5|Abbreviations|||
||Abbreviation||Description|
|EID|||eUICC identifier|
|eSA|||eUICC Security Assurance|
|EUM|||eUICC manufacturer|
|IMEI|||International Mobile Equipment Identity|
|LPA|||Local Profile Assistant|
|PRD|||Permanent Reference Document|
|SAS|||GSMA Security Accreditation Scheme|
|SAS-SM|||SAS for Subscription Management|
|SAS-UP|||SAS for UICC Production|
|SM-DP+|||Subscription Manager Data Preparation +|
|SM-DS|||Subscription Manager (Root or Alternative) Discovery Service|
|TAC|||Type Allocation Code|
|TRE|||Tamper Resistant Element|
|1.6|References valid versions(s).||Refer to the eSIM Certification Applicability table in Annex C of this document to identify the|
|Ref|Document Number||Title|
|[1]||GSMA PRD SGP.21|eSIM Architecture Specification|
|[2]||GSMA PRD SGP.22|eSIM Technical Specification|
|[3]||GSMA PRD SGP.23|eSIM Test Specification|
|[4]||GSMA PRD SGP.25|eUICC for Consumer Devices Protection Profile|
|[5]|GSMA PRD FS.04||Security Accreditation Scheme for UICC Production – Standard|
|[6]|GSMA PRD FS.08||GSMA SAS Standard for Subscription Manager Roles|
|[7]||GSMA PRD SGP.14|GSMA eUICC PKI Certificate Policy|

V3.2.1 Page 4 of 26

RSP Compliance Process

|Ref|Document Number|Title|
|---|---|---|
|[8]|RFC 2119|“Key words for use in RFCs to Indicate Requirement Levels”, S. Bradner [http://www.ietf.org/rfc/rfc2119.txt|](http://www.ietf.org/rfc/rfc2119.txt|)
|[9]|RFC 5280|Internet X.509 PKI Certificate and CRL Profile|
|[10]|GSMA PRD SGP.06|eUICC Security Assurance Principles|
|[11]|GSMA PRD SGP.07|eUICC Security Assurance Methodology|
|[12]|Void|Void|
|[13]|GSMA PRD AA.35|Procedures for Industry Specifications Product|
|[14]|GSMA PRD SGP.08|Security Evaluation of Integrated eUICC based on PP-0084|
|[15]|eUICC Profile Package|Trusted Connectivity Alliance (TCA) eUICC Profile Package: Interoperable Format Technical specification|
|[16]|TCA Test|Trusted Connectivity Alliance (TCA) eUICC Profile Package: Interoperable Format Test Specification|
|[17]|GSMA PRD SGP.18|Security Evaluation of Integrated eUICC based on PP-0117|

## 1.7 Conventions

The key words “MUST”, “MUST NOT”, “REQUIRED”, “SHALL”, “SHALL NOT”, “SHOULD”, “SHOULD NOT”, “RECOMMENDED”, “MAY”, and “OPTIONAL” in this document are to be interpreted as described in RFC2119 [8].

# 2 Compliance Overview

The GSMA Consumer eSIM architecture PRD, SGP.21 [1], specifies the high level security and functional requirements for eSIM Product compliance. The eSIM Technical Specification, SGP.22 [2], provides the technical description of the eSIM architecture, and is the technical reference for test and compliance requirements.

Compliance is essential for interoperability within the Consumer eSIM ecosystem. This document provides the framework within which:

- eUICC, SM-DP+ and SM-DS requiring eSIM PKI certificates for eSIM operation can demonstrate the prerequisite functional and security compliance to the Consumer eSIM requirements.
- An eSIM Device can demonstrate functional compliance to the Consumer eSIM requirements.
The expected means to demonstrate compliance are detailed in this document, together with the declaration templates to be used for an SGP.24 declaration.

Field-Test eUICCs requiring eSIM PKI certificates are exempt from compliance declaration and SHALL be operated according to requirements stated in SGP.21 [1] (version 2.4 or higher). Compliance requirements applicable to the Field-Test eUICCs are described in this document in section 4.2 table 4.

Specific references for all compliance requirements can be found in Annex C, categorised as either “Site Security Requirements”, “Product Security Requirements” or “Functional Requirements”.

V3.2.1 Page 5 of 26

||GSM Association SGP.24 RSP Compliance Process 3 • • Annex C. submitted to • • validation of declaration forms,|It is recommended to refer to Annex C when planning a product or service compliance in order to identify the validity and applicability of referenced specifications and requirements. Compliance Declarations Types To declare compliance with SGP.24, the product SHALL: and GSMA PRD SGP.22 [2]. Have demonstrated its compliance using the means described in SGP.24, and its The compliance declaration templates are in Annex A of this document, and SHALL be RSPCompliance@gsma.com have been met. The Compliance declaration comprises: of the organisation responsible for the declaration, Completed template Annex A.2 or A.3 or A.4 or A.5 or A.9 (as applicable): the compliance details of the declared eSIM Product or service. The GSMA turnaround time for issuing a confirmation of compliance declaration, upon final is 2 working days.|Be compliant with the technical requirements defined in the GSMA PRD SGP.21 [1] for verification once all compliance requirements Completed template Annex A.1: the Product Declaration, which also provides details|Non-confidential|
|---|---|---|---|---|
||Product type|Details of Company and Product Declaration|Details of Product Compliance||
||Device (LPAd) eUICC|Annex A.1 Annex A.1|Annex A.2 Annex A.3||
||SM-DP+|Annex A.1|Annex A.4||
||SM-DS|Annex A.1|Annex A.5||
||Self- Assessment of eUICC Certified products eUICC Fast Track Update|Annex A.1 Annex A.1|Annex A.9 Annex A.10||
||3.1 • V3.2.1|Table 1: Compliance declaration templates NOTE1: No compliance declarations are required for Field-Test eUICC products. NOTE2: Annexes A.6, A.7 and A.8 are reserved for future use. Compliance Maintenance A compliance declaration is an indication of: the initial compliance of the product, at the time of declaration,||Page 6 of 26|

RSP Compliance Process

- the ongoing compliance of the product, including any hardware or software updates affecting eSIM features.
### 3.1.1 New Declarations or Major Update Declarations

For Major updated declarations, it is important to indicate in Annex A.1 that the declaration type is *‘Major Product Update’*.

A new declaration is to be submitted new eSIM products or major changes to previously declared eSIM products such as:

<u>eUICC Products:</u>

- IC Platform Changes
- Major version update (e.g: v2.0 to v3.0)
- Software Security Changes (part of the security TOE)
- Addition of optional features of SGP.22
The process to follow for new or major updates eUICC declarations is to fill and send the latest SGP.24 template (A.1 plus A.3) with all the new information in it. For addition of optional features, new functional testing SHALL be performed on the product using any of the allowed functional testing methods. GSMA will issue a new or updated confirmation of compliance and a new RSP reference (if listed on GSMA Compliance data base) for the new declaration.

### <u>Device (LPAd) Products:</u>

- Major version update (e.g: v2.0 to v3.0)
- Changes on GCF/PTCRB certification
- Addition of optional features of SGP.22
The process to follow for new or major updates Device (LPAd) declarations is to fill and send the latest SGP.24 template (A.1 plus A.2) with all the new information in it. For addition of optional features, new functional testing SHALL be performed on the product using any of the allowed functional testing methods.

GSMA will issue a new or updated confirmation of compliance and a new RSP reference (if listed on GSMA Compliance data base) for the new declaration.

### <u>SM-DP+ or SM-DS Products:</u>

- Major version update (e.g: v2.0 to v3.0)
- Addition of optional features of SGP.22
The process to follow for new or major updates SM-DP+ or SM-DS declarations is to fill and send the latest SGP.24 template (A.1 plus A.4 or A.5) with all the new information in it. For addition of optional features, new functional testing SHALL be performed on the product using any of the allowed functional testing methods.

GSMA will issue a new or updated confirmation of compliance and a new RSP reference (if listed on GSMA Compliance data base) for the new declaration.

V3.2.1 Page 7 of 26

RSP Compliance Process

### 3.1.2 Minor Updated Declarations

For Minor updated declarations, it is important to indicate in Annex A.1 that the declaration type is *‘Minor Product Update’*. A minor updated declaration is to be submitted for any changes to eSIM product that impact RSP functionality such as:

<u>eUICC Products:</u>

- Addition or deletion of a SAS site for the production of the product.
- Minor Version update (e.g: v2.1 to v2.2).
- Removal of optional features of SGP.22
For SAS-UP site updates new or deleted SAS-UP certificate SHALL be provided. In any other case new functional testing SHOULD be performed on the product using any of the allowed functional testing methods. The process to follow for minor updated eUICC declarations is to fill and send the latest SGP.24 template (A.1 plus A.3) reusing the previous information and updating only what is new or updated.

GSMA will issue an updated ‘Confirmation of PKI Certificate Issuance’ for the updated product and will update the GSMA Compliance data base (if listed) with:

- new updated information
- update date
In the cases detailed in sections 3.1.1 and 3.1.2, the declaration will be verified to check the product has demonstrated compliance using the applicable version of SGP.24 (i.e. the initial or latest version) according to the reason for compliance maintenance.

### <u>Device (LPAd) Products:</u>

- Minor Version update (e.g: v2.1 to v2.2).
- Removal of optional feature of SGP.22.
For removal of optional features, new functional testing SHOULD be performed on the product using any of the allowed functional testing methods.

The process to follow for minor updated Device (LPAd) declarations is to fill and send the latest SGP.24 template (A.1 plus A.2) reusing the previous information and updating only what is new or updated.

GSMA will issue an updated ‘Confirmation of Device Compliance’ for the updated product and will update the GSMA Compliance data base (if listed) with:

- new updated information
- update date
In the cases detailed in sections 3.1.1 and 3.1.2, the declaration will be verified to check the product has demonstrated compliance using the applicable version of SGP.24 (i.e. the initial or latest version) according to the reason for compliance maintenance.

### <u>SM-DP+ or SM-DS Products:</u>

- Minor Version update (e.g: v2.1 to v2.2).
- Removal of optional feature of SGP.22.
V3.2.1 Page 8 of 26

|• • 3.1.3|GSM Association SGP.24 RSP Compliance Process allowed functional testing methods. updating only what is new or updated. product and will update the GSMA Compliance data base (if listed) new updated information update date or latest version) according to the reason for compliance maintenance.|For SAS-SM site updates new or deleted SAS-SM certificate SHALL be provided, and in any other case new functional testing SHOULD be performed on the product using any of the The process to follow for minor updated SM-DP+ or SM-DS declarations is to fill and send the latest SGP.24 template (A.1 plus A.4 or A.5) reusing the previous information and GSMA will issue an updated ‘Confirmation of PKI Certificate Issuance’ for the updated with: In the cases detailed in sections 3.1.1 and 3.1.2, the declaration will be verified to check the product has demonstrated compliance using the applicable version of SGP.24 (i.e. the initial Self-Assesment of eUICC Certified Products Updates Declarations|Non-confidential|
|---|---|---|---|
||the declaration type is|For Self-Assessment declarations, it is important to indicate in the Annex A.1 declaration that ‘Self-Assessment of eUICC Certified Products Updates’.||
|• • • • • • • 3.1.4 withdrawn. V3.2.1|the RSP functionality, SAS processes nor they are part of the security TOE. List the changes made to the eUICC product Indicate the impact on the eUICCs deployed on the field. Add reference/report made by eUICC Manufacturer or third party lab Compliance data base and will update the GSMA Compliance data base (if listed) with: new SW version update date Note to indicate ‘Updated via self-assessment’ Product Withdrawal|A Self-Assessment is to be submitted for any changes to eUICC product that do not impact The process to follow for Self-Assessment declarations is to fill and send the latest SGP.24 template A.9 Self-Assessment of eUICC Certified products updates declaration including: Indicate if the change is confidential to GSMA only or to be visible on the GSMA GSMA will issue a revision of the previously issued ‘Confirmation of PKI Certificate Issuance’ Changes to a compliant product that result in it no longer being compliant to the initially declared specifications SHALL be notified to the GSMA with a request for compliance to be|Page 9 of 26|

RSP Compliance Process

The process to follow for a withdrawal of compliance declaration is to complete Annex A.1 indicating the product withdrawal and the reason for it and send an email to <u>RSPCompliance@gsma.com</u> with this information.

As a consequence, GSMA will remove the declaration from its GSMA eSIM Compliance data base.

### 3.1.5 eUICC Fast Track Update Declaration

For eUICC Fast Track Update declarations, it is important to indicate in Annex A.1 declaration that the declaration type is ‘eUICC Fast Track Update’.

The eUICC Fast Track Update declaration is to be submitted for any urgent fixes in eUICC products that support the eUICC OS update mechanism as defined in SGP.21 [1].

The eUICC Fast Track Update declarations is intended to allow updates of the eUICC product in order to fix errors or vulnerabilities which are discovered on already deployed Consumer eUICC Products. This includes scenarios in which the deployment of an update is time critical in order to:

- prevent exploitation of potential security issues of the eUICC;
- or to correct functional issues preventing the expected use of the eUICC.
For this reason, a process for an eUICC Fast Track Update declaration is defined which is intended for cases in which it is not acceptable to wait for the completion of the regular certification processes before deployment of eUICC OS update package, and allow deployments at the same time as submission of the declaration.

An EUM can use the eUICC Fast-Track Update declaration if all of the following conditions are met:

- The target eUICC product has already declared compliance (i.e., the compliance declaration is "active"
1 ) with either SOG-IS Common Criteria or GSMA eSA security evaluation schemes;

- The target eUICC product maintains compliances to the same versions of SGP.21 [1] and SGP.22 [2] in the updated compliance declaration;
- The updated eUICC support the same features (optional and mandatory) as the original eUICC, whether the update affects RSP functions then it is subject to GlobalPlatform functional certification; and
- The target eUICC Product either: o has been evaluated by the security laboratory and impact assessment report has been issued by the security laboratory (NOTE2) indicating that the updated eUICC product is resistant against high attack potential; or o had previously been successfully evaluated by a security laboratory and a new schedule for performing impact assessment with the security laboratory has been confirmed.
NOTE 1: While an eUICC is marked as "update ongoing" on the compliance declaration by the GSMA, there cannot be another fast-track certification update.

V3.2.1 Page 10 of 26

RSP Compliance Process

NOTE 2: Issuing the impact assessment report SHOULD be advised by the certification body in advance. Otherwise, the eUICC Fast Track Update declaration might fail to provide a certification report, revoking the compliance declaration; see below.

An eUICC Fast Track Update declaration (Annex A.10) indicating fast-track SHALL:

- Be initiated from the EUM by sending the Fast Track Update (Annex A.10) to GSMA
- Be acknowledged by GSMA by: o marking the compliance declaration as "update ongoing" indicating within the GSMA eSIM product database or the GSMA’s internal records; and o responding a confirmation of the updated compliance status indicating that there is an eUICC update in progress;
- Be followed by an updated compliance declaration from the EUM upon the completion of full security certifications by sending Annexes A.1 and A.3 to GSMA with re-issued certification report references (including impact assessment report, if it was not previously submitted) as soon as they are available. This MUST be completed within 4 months, where GSMA MAY allow additional 2 months upon request from the security laboratory. Otherwise GSMA will remove the compliance declaration from its GSMA eSIM Compliance database data by marking it as "expired".
## 3.2 eUICC Compliance Expiration

The eUICC manufacturer SHALL maintain SAS-UP accreditation by proper renewal of sites security audits according to GSMA Security Accreditation Scheme (SAS) requirements during the whole manufacturing life of the declared eUICC products.

Functional and security certifications have no expiration dates. Functional and security certification are valid during the whole life cycle of the eUICC for existing products in the field for existing products in the field unless otherwise updated during its lifecycle.

# 4 Compliance Requirements

The compliance requirements are derived from the GSMA SGP.21 [1] eSIM Architecture specification. This section details these requirements and their applicability to eSIM product as:

- Site security requirements for eUICC production sites and Subscription Management service sites,
- Product security requirements (eUICC only),
- Functional requirements, including interoperability.
## 4.1 Site Security Requirements

All eUICC production sites and all SM-DP+ and SM-DS service sites used in GSMA eSIM must hold a valid site security accreditation for the entire time they are being used for eUICC production or Subscription Management service provision.

V3.2.1 Page 11 of 26

RSP Compliance Process

Accreditation is from the GSMA Security Accreditation Scheme (SAS). Further details can be found on the GSMA’s <u>SAS</u> webpage.

The SAS-UP or SAS-SM certificate reference shall be included in the compliance declaration for an eUICC (annex A.3), SM-DP+ (annex A.4) or SM-DS (annex A.5).

### Product type SAS requirement Compliance requirement

### Scheme Required Scope

|eUICC|SAS-UP|• Management of PKI certificates|Provisional or Full|
|---|---|---|---|
|||• Generation of data for personalisation • Personalisation|certification|
|SM-DP+|SAS-SM|• Data centre operations & management • Data Preparation +|Provisional or Full certification|
|SM-DS|SAS-SM|• Data centre operations & management • Discovery Service|Provisional or Full certification|

**Table 2: Operational Security Compliance requirements per product type**

### 4.1.1 Lapse of Compliance

In case of any lapses of RSP compliance as a consequence of a lapse in any individual SAS-UP or SAS-SM certification at eUICC production sites, SM-DP+ or SM-DS services sites used in GSMA eSIM, the following provisions SHALL apply:

1. The GSMA RSP Compliance Team SHALL notify the above loss of SAS certification to all the stakeholders using the listed sites in their eSIM Product declarations (see. Annexes A.3, A.4 and A.5).
2. If all the SAS certifications used by a declared eSIM Product lapse, the GSMA RSP Compliance Team SHALL notify this loss of compliance to relevant stakeholders (primarily participants in the eSIM PKI ecosystem) via the GSMA RSP compliance products database, and via other GSMA communications (e.g. relevant GSMA mailing lists, newsletters, meetings) considered appropriate to inform those stakeholders.
Following a restoration of any individual SAS-UP or SAS-SM certification after a lapse, it will normally be sufficient for a site to submit a valid SAS-UP or SAS-SM certificate to the GSMA RSP Compliance Team in order to regain RSP compliant status. Resubmission of other declaration templates required by this PRD to gain initial RSP compliance is normally not needed unless the information in those declarations has changed.

### 4.1.2 Specific Considerations for eUICC

All SAS-UP scope requirements must be fulfilled; either at the same production site or at multiple production sites, according to the SAS accredited production arrangements for the eUICC.

- Details of all manufacturing sites used in the production of the eUICC shall be provided in its Annex A.3 declaration, clearly identifying the SAS scope for each site,
- All three SAS scope requirements shall be covered by the eUICC production site(s),
V3.2.1 Page 12 of 26

RSP Compliance Process

- The organisation and site intending to apply for the Digital (PKI) Certificate from the GSMA Root CI shall:
-be named on the Annex A.1 declaration for the eUICC -have Management of PKI Certificates within its SAS-UP accreditation scope

## 4.2 Product Security Requirements (eUICCs only)

A protection profile has been developed for eUICC software implementing the GSMA eSIM architecture for Consumer Devices. The protection profile is published as GSMA PRD SGP.25 [4], and registered as a Protection Profile by BSI, reference BSI-CC-PP-0100.

eUICC security evaluations are expected to include:

- the complete Target of Evaluation defined in SGP.25 [4]
- the secure IC platform and OS
- the runtime environment (for example Java Card system)
A Discrete eUICC SHALL use a certified IC platform according to table 3.

The Common Criteria certificates or certificate references

|(product security compliance.|www.commoncriteriaportal.org/products) shall be included in the declaration as evidence of|||
|---|---|---|---|
|Product type|Product Security Requirement Security IC Platform Protection Profile with Augmentation Package Certification (PP-0084) or Security IC Platform Protection Profile, Version 1.0 (PP- 0035)||Compliance requirement Common Criteria certified and listed, or scan of certificate attached.|
|Discrete eUICC|Security evaluation reflecting the security objectives defined in SGP.25 [4], with resistance against high level attack potential. See Annex A.3 for permitted methodologies. Testing to be performed at a SOG-IS lab, accredited in the Smartcards & similar devices technical domain. Table 3: Product Security Compliance requirements for Discrete eUICC A Field-Test eUICCs SHALL use a certified IC platform according to table 4:||Refer to Annex A.3, section A.3.4.2|
|Product type|Product Security Requirement||Compliance requirement|
|Discrete Field- Test eUICC|Security IC Platform Protection Profile with Augmentation Package Certification (PP-0084) or Security IC Platform Protection Profile, Version 1.0 (PP- 0035)||Common Criteria certified and listed, or scan of certificate attached.|

V3.2.1 Page 13 of 26

RSP Compliance Process

|Integrated Field- Test eUICC|Integrated TRE certified following SGP.08 [14] methodology  or SGP.18 [17] methodology Note: the applicability period of SGP.08 [14] and SGP.18 [17] are defined in Annex C.|Certification Report|
|---|---|---|
||Table 4: Secure IC Platform requirements for Field-Test eUICC An integrated eUICC SHALL use a certified TRE according to table 5.||
|Product type|Product Security Requirement Integrated TRE certified following SGP.08 [14] methodology  or SGP.18 [17] methodology Note: the applicability period of SGP.08 [14] and SGP.18 [17] are defined in Annex C. Integrated eUICC  Security evaluation reflecting the security objectives defined in SGP.25 [4], with resistance against high level attack potential. See Annex A.3 for permitted methodologies. Testing to be performed at a SOG-IS lab, accredited in the Smartcards & similar devices technical domain.|Compliance requirement Certification Report Refer to Annex A.3, section A.3.4.2|

**Table 5: Product Security Compliance requirements for Integrated eUICC**

### 4.2.1 Lapse of Compliance

In case of any lapses of RSP compliance as a consequence of a lapse in any individual SAS-UP or SAS-SM certification at eUICC production sites, SM-DP+ or SM-DS services sites used in GSMA eSIM, the following provisions SHALL apply:

1. The GSMA RSP Compliance Team SHALL notify the above loss of SAS certification to all the stakeholders using the listed sites in their eSIM Product declarations (see. Annexes A.3, A.4 and A.5).
2. If all the SAS certifications used by a declared eSIM Product lapse, the GSMA RSP Compliance Team SHALL highlight this loss of compliance to relevant stakeholders (primarily participants in the eSIM PKI ecosystem) via the GSMA RSP compliance products database, and via other GSMA communications (e.g. relevant GSMA mailing lists, newsletters, meetings) considered appropriate to inform those stakeholders.
Following a restoration of any individual SAS-UP or SAS-SM certification after a lapse, it will normally be sufficient for a site to submit a valid SAS-UP or SAS-SM certificate to the GSMA RSP Compliance Team in order to regain RSP compliant status. Resubmission of other declaration templates required by this PRD to gain initial RSP compliance is normally not needed unless the information in those declarations has changed.

V3.2.1 Page 14 of 26

RSP Compliance Process

### 4.2.2 Security Recertification

For eUICC, the impact of the change(s) on the current security certification SHALL be evaluated as per the eSA or CC processes, when product maintenance is performed. An assessment of the eUICC operating system changes would be required to determine if a further security certification is required and eventually its type, e.g. a delta certification, full certification etc.

## 4.3 Functional Compliance Requirements

Functional compliance is a requirement for all eSIM Products to assure correct operation. The eSIM Consumer Test Specification, SGP.23 [3], provides details of all applicable interface and procedural testing.

Each test in SGP.23 [3] can be mapped to a specific set of requirements in the eSIM Technical Specification, SGP.22 [2].

To demonstrate product functional compliance to SGP.22 [2], the permitted, product dependent, test methodologies are:

- Functional testing via industry partner certification schemes (for Consumer eUICC and Consumer Devices (LPA)),
- Functional testing via vendor implemented test methodologies referencing SGP.23 [3] tests (for SM-DP+ and SM-DS).
- Functional testing using third party test tool referencing SGP.23 [3] test (for SM-DP+ and SM-DS).
### 4.3.1 Functional Compliance via Industry Partner Certification Schemes

eSIM Compliance test programmes have been established by industry certification schemes GlobalPlatform, GCF and PTCRB. These provide the required means of test for Consumer eUICCs and Consumer Devices (LPA), referencing the SGP.23 [3] test requirements.

Consumer eUICC (annex A.3) and Consumer Devices (annex A.2) are judged to have met the eSIM functional compliance requirement for a named product if they have a valid, product specific, certification reference from either Global Platform, GCF or PTCRB.

### Functional test Compliance requirement Link to industry

### Product organisation (see Annex C for details) <u>certification scheme</u>

|||GCF Certification including|GCF|
|---|---|---|---|
|||eSIM||
|Consumer|GCF|GCF eSIM Standalone||
|Device (LPA)||certification|GCF|
||PTCRB|PTCRB Certification including|PTCRB|
|||eSIM GP Product Functional||
|Consumer|GlobalPlatform,|Certification to: (1) GSMA|GlobalPlatform|
|eUICC||eUICC Consumer functional test suite||
|V3.2.1|||Page 15 of 26|

|||GSM Association SGP.24 RSP Compliance Process|||||Non-confidential|
|---|---|---|---|---|---|---|---|
||||||(2) TCA Interoperable Profile’ test suite (eUICC Profile Package [14])|||
|4.3.2||||or Third Party Test Tool Permitted|Table 6: Functional compliance via GSMA industry certification scheme partners Functional Compliance via Vendor/ Third Party Implemented Test Plan Permitted for Subscription Management products (SM-DP+ and SM-DS). The vendor specified test plans SHALL reference all SM-DP+/SM-DS tests from the eSIM test specification, SGP.23 [3]. Annex A.4 and Annex A.5 provide further details.|||
||Product type||||Vendor specified test plan permitted|Third party test tool permitted|Reference|
||SM-DP+||Yes|||Yes|SGP.23 [3]|
||SM-DS||Yes|||Yes|SGP.23 [3]|
|4.3.3|• • • V3.2.1|eUICC o o LPA o o|using a 3 rd 3 SM-DP+, SM-DS|Functional Compliance Re-testing bug fix or by an update to fix or mitigate a security vulnerability. rd not required. submitted to GSMA. validation process.|Table 7: Functional compliance via Vendor/ Third Party Implemented Test Plan or Third party test tool permitted Functional compliance SHALL be re-established following a change of either the eUICC operating system, the LPA, the SM-DP+ and SM-DS. The change MAY be triggered by a SHALL be repeated and the new GlobalPlatform certificate SHALL be SM-DP+/SM-DS platform (not on the underlying system components, e.g. OS, VM and database management systems), full functional re-testing|For minor eUICC fixes or updates, functional re-testing SHALL be repeated party GlobalPlatform accredited test tool, and the results SHALL be submitted to GSMA. Re-application for GlobalPlatform re-certification is For all other eUICC updates, the GlobalPlatform eUICC functional certification For all LPA fixes or updates, functional re-testing SHALL be repeated using a party GCF or PTCRB accredited test tool following the GCF or PTCRB For all SM-DP+ and SM-DS fixes or updates where the changes are located on the software functional blocks that are related to the RSP functions of the|Page 16 of 26|

RSP Compliance Process

SHALL be repeated using one of the methodologies accepted, and the results SHALL be submitted to GSMA.

# 5 eSIM Digital Certificates (PKI)

GSMA eSIM uses a Public Key Infrastructure (PKI) Digital Certificate to authenticate the following eSIM system entities that have been confirmed as SGP.24 compliant:

- eUICC
- SM-DP+
- SM-DS
The Public Key Infrastructure (PKI) Digital Certificate of GSMA eSIM may also be used for a Field-Test eUICC which is considered as SGP.24 compliant for the purpose of certificate use if it is operated according to the requirements set for Field-Test eUICCs in SGP.21 [1] (version 2.4 or higher) and SGP.22 [2] (version 2.4 or higher).

Digital Certificates are issued and managed in accordance with GSMA’s PKI Certificate Policy, SGP.14 [9]. Digital Certificate issuance to SGP.24 compliant product is operated on a commercial basis by GSMA appointed Root CIs.

## 5.1 Specific Considerations for eUICC Certificates

The manufacturer of an SGP.24 compliant eUICC is eligible to request *an EUM Certification* *Authority Certificate* from the GSMA CI. The issued EUM CA certificate can be used by the eUICC manufacturer to generate eUICC certificates, as needed.

An issued EUM (PKI) Certificate for the initially declared eUICC product is also allowed to be used with additional eUICC product(s). The following provisions apply:

- A new SGP.24 declaration SHALL be submitted for each additional eUICC product intending to re-use an existing EUM CA certificate,
- The additional product reusing an existing EUM CA Certificate SHALL:
-Have its own evidence of GlobalPlatform Product Functional Certification, -Have its own evidence of security evaluation using a GSMA approved methodology valid at the time of declaration (as identified in SGP.24 Annex

C),
-Be manufactured at a SAS accredited site.

Different EUM CA Certificates MAY be requested for the same eUICC product. A new/updated SGP.24 declaration shall be submitted for any change of SAS site(s) intended to be used to manufacture of a declared eUICC product.

An issued EUM (PKI) certificate for the initially declared eUICC product is also allowed to be used with additional Field-Test eUICC product(s). In this case the provisions set in SGP.21 [1] (version 2.4 or higher) and SGP.22 [2] (version 2.4 or higher) for Field-Test eUICC product(s) apply instead of the requirements for functional compliance and security evaluation. The SAS requirements for handling the PKI certificates and credentials apply in

V3.2.1 Page 17 of 26

RSP Compliance Process

any case. The Field-Test eUICC SHALL use a certified hardware according to section 4.2 of this document.

V3.2.1 Page 18 of 26

RSP Compliance Process

# Annex A Declaration Templates

An eSIM Product declaration consists of Annex A.1 plus either Annex A.2, A.3, A.4,A.5, A.9 or A.10 according to the product type. Refer to the SGP.24 zip file for the following Annex A templates:

- A.1 eSIM Product Declaration
- A.2 Details of Declared Device
- A.3 Details of Declared eUICC
- A.4 Details of Declared SM-DP+
- A.5 Details of Declared SM-DS
- A.9 Details of Self-Assessment of eUICC Certified products updates declaration
- A.10 Details of Declared eUICC Fast Track Update
# Annex B VOID

# Annex C eSIM Certification Applicability (Normative)

This Annex identifies the current requirements and specification versions for Consumer eSIM compliance declarations. Refer to the SGP.24 Annex C for this information.

V3.2.1 Page 19 of 26

GSM Association Non-confidential Official Document SGP.24 - RSP Compliance Process

# Annex D Document Management

## D.1 Document History

|Versio n|Date|Brief Description of Change|Approval Authority|Editor / Compan y|
|---|---|---|---|---|
|V1.0|th 6 Feb 2017|Initial version of SGP.24 V1.0 eSIM Compliance Products|RSPLEN/PSM C|Gloria Trujillo, GSMA|
|V1.1|th 30 May 2017|Minor revision to SGP.24 V1.1 ESIM Compliance Products|RSPLEN|Gloria Trujillo, GSMA|
|V2.0|th 15 Feb 2018|Introduction of functional testing via industry certification schemes. Addition of IC based PP for eUICC (PP-0084) as an interim PP (hardware only) whilst the SGP.25 PP is under development. Addition of an eSIM Certification Applicability table as the means to manage compliance requirements and spec dependencies. Restructure of document to be requirements centric.|RSPLEN|Valerie Townsen d, GSMA|
|V2.1|th 7 Dec 2018|Field Test eUICC and other needed changesField Test eUICC and other needed changes|RSPLEN|Valerie Townsen d, GSMA|
|V2.2|th 29 May 2019|Updated to include the following CRs: RSPCERT39 Doc 7r1: Section 5: align with SAS on PKI reuse RSPCERT39 Doc 8r1: Section 3.1 added on compliance maintenance. RSPCERT39 Doc 13r0: Annex C updated RSPCERT42 Doc 7r0: Section 4.2 and A.3 on security assurance (interim methodology) RSPCERT42 Doc 6r1: Annex C update to security assurance RSPCERT42 Doc19r2: editorials RSPCERT43 Doc 8r2: editorials|eSIM Group|Valerie Townsen d, GSMA|

V3.2.1 Page 20 of 26

GSM Association Non-confidential Official Document SGP.24 - RSP Compliance Process

|||||RSPCERT43bis Doc 3r1:updates following working group review. eSIMWG4#1 Doc 018: updates to Section 3.1 and A.3.4.2 (option 2)|
|---|---|---|---|---|
|V2.3||CR001R002 Addition of eUICC Assurance Scheme Annex A.3 CR004R005 Annex A.4 - Details of SGP.23 testing related to Application Note Issues and check box for revised declaration CR006R001 SGP.24 Introduce GSMA eSA CR007R001 Changes in Annex C|eSIM Group|Gloria Trujillo, GSMA|
|V2.4|30 June 2021|CR0009R01 Clarification of the SGP.22 V2.2 eSIM Application Note CR0012R01 eUICC Statement of Security Evaluation Completion validity five years CR0013R01 Deadline to commence interim solution evaluations CR0014R01 Add of Integrated eUICC CR0015R00 Evaluation project start and finalisation CR0016R00 Optional SetEditDefaultDpAddr and SetEditNickname CR0017R00 Optional support of downloading PPR to removable eUICC CR0018R02 Change SIMalliance to TCA in SGP.24 CR0019R01 Change SIMalliance to TCA in SGP.24 Annex A.3 CR0020R00 - Fix in Annex C CR0021R02 eUICC Supporting multiple TCA ePP specs|ISAG|Gloria Trujillo, GSMA|
|V2.4.1|th 16 Decemb er 2021|CR0025R01 - NFC compliance CR0026R00 - Editorial change section 4.2 table 4 CR0027R01 - Alignment of Table C2 with chapter 3.1 CR0029R00 - Removing self-reference in Table C1 CR0023R02 – Interim Security Certification Extension|ISAG|Gloria Trujillo, GSMA|
|V2.4.2|28th January 2022|CR0034R01 - Add Consumer v2.4 to Annex C CR0028R04 - Enable field test eUICC and add Consumer v2.4 to Annex C|ISAG|Gloria Trujillo, GSMA|
|V2.4.3|th 19 May 2022|CR0033R02 – Add flexibility on EUM PK Certificate use CR0032R03 – Lapses in Compliance|ISAG|Gloria Trujillo, GSMA|

V3.2.1 Page 21 of 26

GSM Association Non-confidential Official Document SGP.24 - RSP Compliance Process

|V2.4.4|th 8 August 2022|CR0057R02 – Bug fixing related to contradictory dates CR0060R01 – SAS-UP subsequent update v2.4.4 CR0062R01 – SAS-SM subsequent update v2.4.4 - SM-DP+ CR0064R01 – SAS-SM subsequent update v2.4.4 - SM-DS CR0065R02 - Removal of interim methodology in Annex A.3 CR0068R01 - eUICC Category Note V2.4.4 CR0069R00 - Annex A.1, add linkage to other SGP.24 annexes CR0070R00 - Update SGP.08 reference|ISAG|Gloria Trujillo, GSMA|
|---|---|---|---|---|
|V2.5|th 28 March 2023|CR0074R01 - Remove application note from Core Spec CR0075R00 - Remove application note from Annex A.4 CR0077R01 - Add reference to SGP.09 CR0079R01 - Add SGP.09 in Annex A.3 CR0080R02 - Add SGP.18 V1.0 reference CR0081R02 - Add SGP.18 V1.0 in Annex A.3 CR0089R01 - Add SGP.21 V2.5 reference CR0084R04 - Fast Track for updated compliance declarations of Euicc CR0085R02 - Add certification expiration CR0091R01 - Product declaration type definiton|ISAG|Gloria Trujillo, GSMA|
|3.0|st 1 Decemb er 2023|CR0035R01 - Addition of V3.0 optional features into Annex A.2 CR0036R01 - Addition of V3.0 optional features into Annex A.3 CR0037R01 - Addition of V3.0 optional features into Annex A.4 CR0038R01 - Addition of V3.0 optional features into Annex A.5 CR0039R01 - Annex A.5 alignment with Annex A.4 CR0040R00 - Annex A.4 alignment with Annex A.5 for functional testing CR0041R00 - Modify Certificate Revocation Management from optional to conditional into Annex A.3CR0042R00 - Modify Certificate Revocation Management from optional to conditional into Annex A.4 CR0043R00 - Modify Certificate Revocation Management from optional to conditional into Annex A.5|ISAG|Gloria Trujillo, GSMA|

V3.2.1 Page 22 of 26

GSM Association Non-confidential Official Document SGP.24 - RSP Compliance Process

CR0044R00 - Remove Certificate Revocation Management from optional feature in Annex

A.2 CR0045R01 - Covering the PKI infrastructure defined in SGP.22 v3.0 - Annex A.1 CR0046R01 - Covering the PKI infrastructure defined in SGP.22 v3.0 - Annex A.3 CR0047R01 - Lapse in Compliance CR0048R01 - Covering the PKI infrastructure defined in SGP.22 v3.0 - Annex A.4 CR0049R01 - Covering the PKI infrastructure defined in SGP.22 v3.0 - Annex A.5 CR0050R01 – AnnexA.4 CR0051R01 – AnnexA.5 CR0052R01 - Annex A.1, add linkage to other SGP.24 annexes CR0056R00 - SM-DS Additional Optional items and features CR0053R01 - eUICC Additional Optional items and features CR0054R01 - SM-DP+ Additional Optional items and features CR0055R01 - Device Additional Optional items and features CR0058R01 - Avoid redundancy on dates CR0059R01 - SAS-UP subsequent update v3.0 CR0061R01 – SAS-SM subsequent update v3.0 SM-DP+ CR0063R01 - SAS-SM subsequent update v3.0 SM-DS CR0066R02 - Removal of interim methodology in Annex A.3 CR0067R01 - eUICC Category Note V3.0 CR0071R01 – Update Applicability table with SGP.21 V3.0 CR0072R01 – Remove application note from Core Spec CR0073R01 - Remove application note from Annex A.4 CR0076R01 – Add reference to SGP.09 CR0078R01 - Add SGP.09 in Annex A.3 CR0082R02 - Add SGP.18 V1.0 reference CR0083R02 - Add SGP.18 V1.0 in Annex A.3 CR0088R01 - Add SGP.21 v2.5 and SGP.21 and SGP.22 V3.0 references CR0091R01 – Product declaration type <u>definiton</u>
V3.2.1 Page 23 of 26

GSM Association Non-confidential Official Document SGP.24 - RSP Compliance Process

|||||CR0092R01 - Add certification expiration CR0093R00 - Remove Term Infocentre2 from Annex A.2 CR0094R00 – Remove Term Infocentre2 from Annex A.4 CR0095R00 – Remove Term Infocentre2 from Annex A.5 CR0096R01 - Remove Term Infocentre2 from SGP.24 Core Spec CR0097R01 - Fast-track for updated compliance declarations of Euicc CR0111R01 - GlobalPlatform Terminology Changes CR0112R01 - Applicability Table Changes CR0113R01 - Product Variant clarifications on Core Spec CR0120R01 - Annex A.1 GSMA Database Visibility CR0121R01 - SGP.XX V3.1 reference in Applicability Table|
|---|---|---|---|---|
|SGP.24 V3.1|22 March 2024|CR0122R03 - Compliance Maintenance Clarification v3.1 CR0123R04 - Product declaration type changes alignement with compliance maintenance CR0126R02 - Delete all V2.X references from Applicability Table CR0131R01 - New Annex A.6 – Self- Assessment CR0135R01 - Add new SGP.25, SGP.06 and SGP.07 V2.0 CR0137R00 - Change title to Fast Track Update CR0133R03 - Security Recertification v3 CR0140R00 - Removal of Product declaration table from Annex A.3 CR0141R01 - Changes in Annex A.1 for aligment with SGP.24 V2.6 CR0143R02 - Changes on Product declaration Type in SGP.24 V3.1 core specification CR0145R00 - Applicability Table Changes in SGP.24 V3.1 CR0149R00 - Clarifying Root SM-DS in SGP.24 v3.1|ISAG|Gloria Trujillo, GSMA|

V3.2.1 Page 24 of 26

GSM Association Non-confidential Official Document SGP.24 - RSP Compliance Process

|SGP.24 V3.2|27 January 2025|CR0156R01 - Clarification to compliance processes for field test eUICC CR0157R01 - Clarification to eUICC hardware platform certification requirements CR0158R00 - Further changes on Compliace Declaration type section CR0160R01 - Add newest version of SGP.08 and SGP.18 into applicability table CR0155R01 - SGP24_Section4.3.3_Functional_Compliance _Re-testing_v3 CR0171R02 - Applicability Table changes CR0175R01 - Further changes to Functional Compliance re-testing CR0173R00 - Add eUICC Fast Track in Annex A.1 CR0176R06 - Fast Track update improvement CR0177R04 - Add Annex A.10 CR0182R01 - Remove GSMA turnaround time CR0185R02 - Final Alignments between V2.6 and V3.2 CR0188R01 - New field on GSMA Certificate Issuer name Annex A.3 CR0193R02 - New field on GSMA Certificate Issuer name Annex A.4 CR0194R02 - New field on GSMA Certificate Issuer name Annex A.5 CR0196R01 - GlobalPlatform Test Suite Correlation table CR0201R00_Extract Applicability table from SGP.24 V2.6 core CR0203R00_Extract Applicability table from SGP.24 V3.2 core CR0204R01_Deletion of Annex C from SGP.24 V3.2|ISAG|Gloria Trujillo, GSMA|
|---|---|---|---|---|
|SGP.24 V3.2.1|28 July 2025|CR0236R01 - Add Application Note Statement and verification into A.3|eSIMG|Gloria Trujillo, GSMA|

V3.2.1 Page 25 of 26

|GSM Association D.2|Official Document SGP.24 - RSP Compliance Process Other Information|Non-confidential|
|---|---|---|
|Type|Description||
|Document Owner|Gloria Trujillo||
|Editor / Company|GSMA||
|V3.2.1|It is our intention to provide a quality product for your use. If you find any errors or omissions, please contact us with your comments. You may notify us at Your comments, suggestions or questions are always welcome.|prd@gsma.com Page 26 of 26|
