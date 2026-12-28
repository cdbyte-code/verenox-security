# Microsoft Security Stack: Identity, SIEM, Devices and Data

This project secures the Microsoft 365 side of the fictional company Verenox Aerospace Supply. It was built in a lab tenant on trial licenses, then used the way a SOC would use it: identity controls, a cloud SIEM with detections, managed and patched devices, data protection, and a full investigation of a business email compromise. All users and data are synthetic, and all test activity was generated deliberately.

## Problem

Verenox moved email and identity to Microsoft 365. Its sign-ins now face the internet, laptops work from home, and invoices and payment emails pass through Exchange Online. The company needed control over who can sign in and how, visibility into cloud identity and mailbox activity, managed and patched devices, and protection for sensitive data. The SOC also had to show it could investigate a cloud account takeover from end to end.

## Architecture

| Component | What it is | Role |
|---|---|---|
| Tenant `verenoxlab.onmicrosoft.com` | Microsoft 365 Business Premium + E5 trial | Entra ID, Exchange Online, Intune, Defender, Purview |
| `law-verenox-sec` | Log Analytics workspace with Microsoft Sentinel, managed in the Defender portal | Receives Entra sign-in and audit logs and Microsoft 365 activity |
| `win-cloud01` (DESKTOP-7FG9R9H) | Windows 11 24H2 VM, Entra-joined | Intune-managed and onboarded to Defender for Endpoint |
| `VRX-DC01` (192.168.100.11) | Windows Server 2025 domain controller from [02-ad-setup/](../02-ad-setup/) | Source of the users mirrored to Entra ID; now also the DHCP server |
| Azure subscription 1 | Azure subscription with a budget alert | Assessed by Defender for Cloud |

## What I built

- **Identity:**
  - Mirrored 10 users and 4 groups from on-prem AD into Entra ID with Microsoft Graph PowerShell.
  - Replaced security defaults with 3 Conditional Access policies: MFA for admins (enforced), and blocks for legacy authentication and unexpected countries (both in report-only mode). Each was tested with What If first ([conditional-access.md](conditional-access.md)).
  - Created a break-glass account that is excluded from every policy and monitored by a Sentinel rule.
  - Made User Administrator just-in-time with PIM: eligible assignment, MFA and justification on activation, 2-hour maximum.
- **SIEM:** Microsoft Sentinel with the Entra ID and Microsoft 365 connectors, and **5 KQL hunting queries** ([kql/](kql/)): failed sign-ins by user, new-country sign-ins, MFA failures, new admin role assignments and risky sign-ins. There is also an analytics rule that raises a High-severity incident on **any break-glass sign-in**, with entity mapping and alert grouping.
- **Devices:** `win-cloud01` was Entra-joined and auto-enrolled in Intune, with:
  - a compliance policy (BitLocker, firewall, minimum OS build);
  - a 10-minute screen-lock profile;
  - its BitLocker key escrowed to Entra ID.

  It was onboarded to Defender for Endpoint and verified with a test alert.
- **Vulnerability management:** used Defender Vulnerability Management to patch `win-cloud01` from **5,079 vulnerabilities to 0** ([patching-story.md](patching-story.md)).
- **Cloud posture:** fixed Defender for Cloud recommendations (security contact, high-severity alert emails to the Owner role, a second subscription owner). The Microsoft cloud security benchmark went from **57 to 58 of 63** controls passed ([defender-for-cloud.md](defender-for-cloud.md)).
- **Automation:**
  - a CSV-driven joiner/mover/leaver PowerShell script for AD, with `-WhatIf`, idempotency and a CSV action log;
  - an Entra leaver script that revokes sessions ([scripts/](scripts/)).
- **Network services:**
  - DHCP on the domain controller (scope, options, an exclusion and a reservation), authorised in AD;
  - an AD-integrated reverse DNS zone;
  - a helpdesk troubleshooting guide written from real faults ([notes/dns-dhcp-troubleshooting.md](notes/dns-dhcp-troubleshooting.md)).
- **Data protection (Purview):**
  - Sensitivity labels `Public`, `Verenox Internal` and `Verenox Confidential - CUI`, ordered so that lowering CUI requires a justification, and published to all users.
  - A DLP policy for **U.S. SSNs shared outside the organisation**, across Exchange, SharePoint and OneDrive. It was tested in simulation mode, then turned on in notify-only mode.

## What I found and investigated

- **Break-glass sign-in ([VRX-0101](tickets/VRX-0101-breakglass-signin.md)).** The rule fired about 7 minutes after a planned sign-in. Alert grouping merged 2 alerts into 1 incident. I checked the account for follow-up activity and closed the incident as a benign positive.
- **Business email compromise ([VRX-0102](tickets/VRX-0102-bec-mpatel.md), [customer summary](tickets/VRX-0102-customer-summary.md)).** I rebuilt the attack timeline from SigninLogs, AuditLogs and the unified audit log and found:
  - a **single-factor sign-in from a new IP and device**;
  - a hidden inbox rule named `.` moving "invoice" and "payment" emails to RSS Feeds and marking them as read;
  - a **new MFA device** registered 10 minutes later;
  - an **OAuth consent grant** with `offline_access`.

  I tied the rule to its exact sign-in session by joining `AADSessionId` to `SigninLogs.SessionId`. I contained the account in **five timed steps** (revoke sessions, reset the password, remove the MFA device, delete the rule, revoke the consent) and proved each step from the logs.
- **The SIEM missed an event that the source had.** The attacker's `New-InboxRule` never reached Sentinel's `OfficeActivity`, although my later `Remove-InboxRule` did. I did not prove why: the feed was new, and Microsoft gives no guaranteed delivery time for the API behind it. The rule was proven from the unified audit log and `Get-InboxRule` instead. An empty SIEM query is not proof that nothing happened.
- **Patching fixes code, not configuration.** Updates closed all 5,079 CVEs (158 Critical, 56 with a public exploit) and 35 missing KBs. All 60 configuration recommendations remained, and they need policy, not patches.
- **DLP simulation alerts stay out of the main queue.** In simulation mode, alerts appear only on the policy's own simulation page, not on the DLP Alerts page or in Defender. A SOC that watches only the main queue would not see them. With the policy on, a test email showed a **policy tip before sending**, a **user notification naming both conditions** and a **High-severity alert 3 minutes later**.
- **A gap in my own design.** The BEC sign-in was single-factor because CA001 covers admins only. That became the first recommendation: MFA for all users.

## How it connects

- The cloud users and groups mirror the AD domain in [02-ad-setup/](../02-ad-setup/), and the JML script uses the same OUs and groups.
- The KQL builds on the SPL-to-KQL translations in [07-splunk-analyst-workflow/](../07-splunk-analyst-workflow/). Those translations had not been run against a live workspace; here they run against real Sentinel data.
- The ticket format, FACT/JUDGMENT analysis and customer summary follow the templates from that project.
- The DHCP reservation keeps `win-endpoint` on `192.168.100.30`, the address the Splunk forwarder and the rest of the lab expect.

## Evidence

Screenshots and CSV exports are in [evidence/](evidence/). IP addresses, tenant IDs and personal details are blurred.

**Identity**
- [`entra-users.png`](evidence/entra-users.png), [`entra-groups.png`](evidence/entra-groups.png): users and groups mirrored from AD
- [`role-entra-user-admin.png`](evidence/role-entra-user-admin.png), [`role-rbac-reader.png`](evidence/role-rbac-reader.png): Entra roles compared with Azure RBAC
- [`ca-policies.png`](evidence/ca-policies.png): the three Conditional Access policies and their states
- [`ca-whatif-1a.png`](evidence/ca-whatif-1a.png) to [`ca-whatif-3b.png`](evidence/ca-whatif-3b.png): What If tests for each policy
- [`ca-report-only.png`](evidence/ca-report-only.png): what a report-only policy would have done to a real sign-in
- [`pim-settings.png`](evidence/pim-settings.png), [`pim-eligible.png`](evidence/pim-eligible.png), [`pim-activation.png`](evidence/pim-activation.png), [`pim-audit.png`](evidence/pim-audit.png): just-in-time admin, end to end

**SIEM**
- [`sentinel-connectors.png`](evidence/sentinel-connectors.png): Entra ID and Microsoft 365 connected
- [`kql-1-failed-signins.png`](evidence/kql-1-failed-signins.png) to [`kql-5-risky-signins.png`](evidence/kql-5-risky-signins.png): the five hunting queries with results
- [`sentinel-rule-a.png`](evidence/sentinel-rule-a.png), [`sentinel-rule-b.png`](evidence/sentinel-rule-b.png): the break-glass analytics rule
- [`sentinel-incident.png`](evidence/sentinel-incident.png), [`sentinel-entities.png`](evidence/sentinel-entities.png), [`sentinel-closed.png`](evidence/sentinel-closed.png): the incident, triaged and closed

**Devices and posture**
- [`intune-device.png`](evidence/intune-device.png), [`compliance-noncompliant-a.png`](evidence/compliance-noncompliant-a.png), [`compliance-compliant.png`](evidence/compliance-compliant.png): enrollment and the compliance fix
- [`config-applied.png`](evidence/config-applied.png): the screen-lock profile applied
- [`defender-device.png`](evidence/defender-device.png), [`defender-test-alert.png`](evidence/defender-test-alert.png): Defender onboarding and its test alert
- [`vuln-before-a.png`](evidence/vuln-before-a.png) and [`vuln-after-a.png`](evidence/vuln-after-a.png) (`-b`, `-c` for each tab), plus CSV exports: patching before and after
- [`mcsb-before.png`](evidence/mcsb-before.png), [`mcsb-after.png`](evidence/mcsb-after.png), [`dfc-email-notifications.png`](evidence/dfc-email-notifications.png), [`dfc-second-owner.png`](evidence/dfc-second-owner.png): Defender for Cloud fixes and the benchmark

**Automation and network services**
- [`jml-whatif.png`](evidence/jml-whatif.png), [`jml-run.png`](evidence/jml-run.png), [`jml-log.png`](evidence/jml-log.png): the JML script as a dry run, a real run and its log
- [`entra-leaver.png`](evidence/entra-leaver.png), [`entra-leaver-audit.png`](evidence/entra-leaver-audit.png): the cloud leaver and its audit trail
- [`dhcp-scope.png`](evidence/dhcp-scope.png), [`dhcp-client.png`](evidence/dhcp-client.png), [`dhcp-lease.png`](evidence/dhcp-lease.png), [`dhcp-apipa.png`](evidence/dhcp-apipa.png): DHCP working, and broken on purpose
- [`dns-reverse-before.png`](evidence/dns-reverse-before.png), [`dns-reverse-after.png`](evidence/dns-reverse-after.png), [`dhcp-log.png`](evidence/dhcp-log.png): the reverse zone and the PTR investigation

**BEC investigation**
- [`purview-audit-enabled.png`](evidence/purview-audit-enabled.png): unified audit logging confirmed live
- [`bec-signins-a.png`](evidence/bec-signins-a.png), [`bec-signins-b.png`](evidence/bec-signins-b.png): the pivot sign-in (brown blur = phone, grey = laptop)
- [`bec-inboxrule.png`](evidence/bec-inboxrule.png): the `New-InboxRule` audit record and the live rule
- [`bec-session-correlation.png`](evidence/bec-session-correlation.png): the rule traced to its sign-in session
- [`bec-auditlog.png`](evidence/bec-auditlog.png): the new MFA device and the consent grant
- [`bec-inboxrule-sentinel.png`](evidence/bec-inboxrule-sentinel.png): only the responder's `Remove-InboxRule` reached Sentinel
- [`bec-containment-audit.png`](evidence/bec-containment-audit.png), [`bec-contained.png`](evidence/bec-contained.png), [`bec-contained-mfa.png`](evidence/bec-contained-mfa.png), [`bec-contained-consent.png`](evidence/bec-contained-consent.png): containment, proven step by step

**Data protection**
- [`purview-default-labels.png`](evidence/purview-default-labels.png), [`purview-labels.png`](evidence/purview-labels.png), [`purview-label-policy-a.png`](evidence/purview-label-policy-a.png): the built-in labels, the final label order and the publishing policy
- [`dlp-policy.png`](evidence/dlp-policy.png): the DLP policy settings
- [`dlp-tip.png`](evidence/dlp-tip.png), [`dlp-notification.png`](evidence/dlp-notification.png), [`dlp-alert.png`](evidence/dlp-alert.png): the policy tip before sending, the user notification and the admin alert

## What was hard

| Problem | Cause | Fix |
|---|---|---|
| The unified audit log couldn't be switched on (`InvalidOperationInDehydratedContextException`) | Exchange Online's first-time setup on a new tenant hadn't finished replicating | Checked `Get-OrganizationConfig` until `IsDehydrated` showed False, then enabled auditing in a fresh session |
| The VM registered with Entra but wouldn't join (`8018000a`) | A stale MDM enrollment from a failed attempt | Restored the clean snapshot and joined through "Join this device to Microsoft Entra ID" |
| No MFA prompt during testing | The browser reused a session ("satisfied by claim in the token") | Tested in fresh private windows, and read the sign-in log's authentication details |
| `Connect-MgGraph` crashed with `TypeLoadException` | The Graph and Exchange Online modules load conflicting authentication libraries in one session | Kept separate PowerShell windows for Graph and Exchange |
| The JML script left a half-created account | The tenant requires 14-character passwords, and the script continued after the failure | Removed the partial account and re-ran the script; rollback on failure is the next improvement |
| A DHCP client got `.31` instead of its reservation | The reservation used a placeholder MAC | Rebuilt it with the client's real MAC address |
| Defender showed 0 vulnerabilities on an unpatched VM | The first assessment hadn't finished | Waited, captured the "before" state as CSV exports, then patched |

## What I would improve

- **Require MFA for all users** (CA004), prefer phishing-resistant methods, and move CA002 and CA003 from report-only to On after reviewing their results.
- **Build the detections this investigation needed:**
  - inbox rules that move mail to RSS Feeds, Archive or Conversation History, or have a 1–2 character name;
  - a new MFA method within an hour of a sign-in from a new device;
  - consent to an app by a non-admin.
- **Restrict user consent** to verified publishers with low-risk permissions, and turn on the admin consent workflow.
- **Apply the Windows security baseline and attack surface reduction rules through Intune** (audit mode first) to close the 60 configuration recommendations. Automate patching with Windows Update for Business rings.
- **Restrict "Anyone" sharing links** in OneDrive and SharePoint, and add encryption to the CUI label.
- **Add rollback to the JML script**, so a failed step removes the partial account.

## Honest limitations

- Built on trial licenses: Microsoft 365 Business Premium (ends 13 Jan 2027), Microsoft 365 E5 for Entra ID P2, Defender for Endpoint P2 and Purview (ends 15 Jan 2027, to be cancelled before renewal), and the Sentinel free trial.
- The phishing and session-token theft steps of the BEC scenario are described, not performed. The post-compromise actions were carried out on a lab account, and the inbox rule was created from the laptop session rather than the "attacker" phone.
- Only the admin MFA policy is enforced; the legacy-auth and country policies stayed in report-only mode.
- Secure score was not calculated for this single-resource subscription, so the benchmark is used instead.
- The PTR record for the DHCP reservation did not auto-register and was created manually. This is still an open item.
- The on-prem endpoint is not hybrid-joined; a separate Entra-joined VM was used for Intune and Defender.

## Skills shown

Microsoft Entra ID, Conditional Access, MFA, PIM, break-glass accounts, Azure RBAC, Microsoft Graph PowerShell, Microsoft Sentinel, KQL, analytics rules, entity mapping, incident triage, Microsoft Defender for Endpoint, Defender Vulnerability Management, Defender for Cloud, Microsoft cloud security benchmark, Intune, compliance policies, BitLocker, BEC investigation, OAuth consent abuse, unified audit log, Exchange Online PowerShell, incident containment, Microsoft Purview, sensitivity labels, DLP, DHCP, DNS, PowerShell automation, joiner/mover/leaver
