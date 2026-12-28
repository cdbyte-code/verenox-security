# VRX-0102: Business email compromise, mpatel

> **Simulated post-compromise activity on a lab account; the phishing and token-theft steps are described, not performed.** All "attacker" actions were carried out by the lab owner in the Verenox lab tenant.

| Field | Value |
| --- | --- |
| **Severity** | High |
| **Status** | Closed (contained) |
| **Classification** | True positive (authorised simulation) |
| **Analyst** | Lab Admin |
| **Affected** | User `mpatel@verenoxlab.onmicrosoft.com` (Maya Patel, Finance); mailbox, Entra ID account |
| **Investigation window** | 2026-12-18 18:16 to 21:15 PST (2026-12-19 02:16 to 05:15 UTC) |
| **Data sources** | SigninLogs, AuditLogs (Sentinel / Defender advanced hunting), unified audit log (`Search-UnifiedAuditLog`), Exchange Online (`Get-InboxRule`), Entra admin center |
| **MITRE ATT&CK** | T1566.002 Spearphishing Link *(described)*; T1557 Adversary-in-the-Middle *(described)*; T1539 Steal Web Session Cookie *(described)*; T1078.004 Valid Accounts: Cloud Accounts; T1564.008 Hide Artifacts: Email Hiding Rules; T1098.005 Account Manipulation: Device Registration; T1528 Steal Application Access Token |

## Summary

Someone signed in to Maya Patel's account from a new phone and network without MFA. They then set up three ways to keep access and stay hidden:

- an inbox rule named `.` that moved any email about invoices or payments to the RSS Feeds folder and marked it as read;
- a second Microsoft Authenticator on another phone;
- a consent grant that lets an app read her profile and keep a refresh token.

These are the usual set-up steps for business email compromise (BEC). The attacker hides the victim's payment emails, then sends their own "please update our bank details" message.

All three footholds were removed. The account's sessions were revoked and its password was reset.

## Scenario (described, not performed)

The assumed entry was an adversary-in-the-middle phishing page (T1566.002, T1557). It relays the real Microsoft sign-in and steals the session cookie after MFA (T1539). The lab reproduces everything that happens *after* the attacker holds a working session. That part is what leaves evidence in Verenox's logs.

## Timeline

All times are 2026-12-18 PST, with UTC in the next column (2026-12-19).

| PST | UTC | Event | Source |
| --- | --- | --- | --- |
| 18:16 | 02:16 | Exercise start | Analyst note |
| **18:21** | **02:21** | **Pivot sign-in:** One Outlook Web from a **new IP**, iPhone / Mobile Safari 27.2 / iOS 18.7, after a run of Windows 10 / Edge sign-ins. `AuthenticationRequirement` = **singleFactorAuthentication** | SigninLogs |
| **18:45:08** | **02:45:08** | **Inbox rule `.` created** in Outlook on the web: SubjectOrBodyContainsWords `invoice;payment` → MoveToFolder `RSS Feeds`, MarkAsRead `True`, StopProcessingRules `True` | Unified audit log (`New-InboxRule`) |
| 18:51–18:53 | 02:51–02:53 | My Sign-ins opened from the iPhone | SigninLogs |
| **18:55** | **02:55** | **New MFA method:** "User started security info registration", then "User registered security info" (×2). Microsoft Authenticator on a second phone. | AuditLogs |
| 18:58 | 02:58 | Graph Explorer sign-in fails with ResultType **65001** (consent required) | SigninLogs |
| **18:59:32** | **02:59:32** | **Consent to application:** Graph Explorer; "Add delegated permission grant" by mpatel (`openid profile User.Read offline_access`) | AuditLogs |
| 19:00 | 03:00 | Graph Explorer sign-in succeeds (ResultType 0) | SigninLogs |
| 20:02:47 | 04:02:47 | **Containment 1:** sessions revoked ("Update StsRefreshTokenValidFrom Timestamp") | AuditLogs |
| 20:03:10 | 04:03:10 | **Containment 2:** "Reset password (by admin)" | AuditLogs |
| 20:04:18 | 04:04:18 | **Containment 3:** "Admin deleted security info" (second Authenticator removed) | AuditLogs |
| 20:05:33 | 04:05:33 | **Containment 4:** `Remove-InboxRule` by admin | Unified audit log |
| 21:13:19 | 05:13:19 | **Containment 5:** "Remove delegated permission grant": mpatel's Graph Explorer consent | AuditLogs |

**Note on 21:12:21:** a "Remove delegated permission grant" and an "Add delegated permission grant" by admin appear at the same second. They are the admin's **own** Microsoft Graph PowerShell consent being updated to add the scopes needed for containment step 5. They are not related to the incident. Confirm with `TargetResources` (display name *Microsoft Graph Command Line Tools*).

**Unrelated activity in the window:** a DLP test by the lab owner at 19:13–19:15 PST created a OneDrive "Anyone" sharing link and sent an email externally from mpatel's account. It is a separate exercise, listed here so it isn't mistaken for attacker activity.

## Evidence

**1. Sign-ins: the account's story, oldest first**

```kusto
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName startswith "mpatel"
| project TimeGenerated, IPAddress, Location, AppDisplayName, ClientAppUsed,
          Browser = tostring(DeviceDetail.browser), OS = tostring(DeviceDetail.operatingSystem),
          ResultType, AuthenticationRequirement
| order by TimeGenerated asc
```

Result: at 18:21 the IP, device, browser and OS all change at once (Windows/Edge to iPhone/Safari), and MFA was not required.

**2. The inbox rule: how it was made, and that it was still active**

```powershell
Search-UnifiedAuditLog -StartDate (Get-Date).AddHours(-3) -EndDate (Get-Date) `
  -UserIds mpatel@verenoxlab.onmicrosoft.com `
  -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules |
  Select-Object CreationDate, Operations, AuditData | Format-List

Get-InboxRule -Mailbox mpatel@verenoxlab.onmicrosoft.com |
  Format-List Name, SubjectOrBodyContainsWords, MoveToFolder, MarkAsRead, StopProcessingRules
```

Result: `New-InboxRule` at 02:45:08 UTC from `Owa2` (Outlook on the web). The `Parameters` show the rule name `.`, the keywords `invoice;payment`, the target `RSS Feeds`, `MarkAsRead` and `StopProcessingRules`. `Get-InboxRule` confirmed that the rule was active on the mailbox.

**3. Session correlation: which sign-in session created the rule**

```kusto
SigninLogs
| where UserPrincipalName startswith "mpatel"
| where SessionId == "<AADSessionId from the rule's AuditData>"
| project TimeGenerated, IPAddress, AppDisplayName, Browser = tostring(DeviceDetail.browser)
```

Result: the rule's `AADSessionId` maps to the Windows/Edge session that began at 18:23 (One Outlook Web). In a real case, this join proves that a rule came from the attacker's session, not just that it appeared around the same time.

**4. Identity changes: MFA method and consent**

```kusto
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName has_any ("security info", "Consent to application")
| project TimeGenerated, OperationName, Actor = tostring(InitiatedBy.user.userPrincipalName), TargetResources
```

**5. Containment actions, from the logs**

```kusto
AuditLogs
| where TimeGenerated > ago(3h)
| where tostring(InitiatedBy.user.userPrincipalName) startswith "admin@"
| project TimeGenerated, OperationName, Target = tostring(TargetResources[0].userPrincipalName), Result
| order by TimeGenerated asc
```

```kusto
AuditLogs
| where TimeGenerated > ago(3h)
| where OperationName has "permission grant"
| project TimeGenerated, OperationName, Actor = tostring(InitiatedBy.user.userPrincipalName)
```

**Screenshots** (IP addresses blurred: brown = phone / mobile data, grey = laptop)

- `evidence/purview-audit-enabled.png`: unified audit log confirmed live
- `evidence/bec-signins-a.png`, `bec-signins-b.png`: the pivot sign-in
- `evidence/bec-inboxrule.png`: the `New-InboxRule` audit record and `Get-InboxRule` output
- `evidence/bec-inboxrule-sentinel.png`: only the responder's `Remove-InboxRule` reached Sentinel
- `evidence/bec-session-correlation.png`: the rule's session mapped to sign-ins
- `evidence/bec-auditlog.png`: security info registration and consent
- `evidence/bec-containment-audit.png`: revoke, reset, MFA removal
- `evidence/bec-contained.png`: `Get-InboxRule` returns nothing
- `evidence/bec-contained-mfa.png`: remaining methods (original Authenticator and Windows Hello)
- `evidence/bec-contained-consent.png`: Graph Explorer, no user consent remaining

## Analysis

**FACT:** at 18:21 mpatel signed in from a new IP and a new device type, using a single factor. Within 38 minutes the account created a hiding rule for payment emails, registered a new MFA device and granted an app offline access.

**FACT:** each of the three changes leaves access or concealment in place even after a password reset:

- the rule keeps hiding replies;
- the MFA device passes the second factor for whoever holds it;
- the consent grant lets the app refresh its tokens.

**JUDGMENT:** the sequence matches the common BEC persistence pattern: hide the evidence, keep MFA access, keep token access. In a real incident this account would be treated as fully compromised. All five footholds would have to be removed, because removing only some of them leaves the account open.

**Scope checks:**

- `Get-InboxRule` showed only the `.` rule, so there was no forwarding rule.
- `Get-Mailbox` showed `ForwardingSmtpAddress` and `ForwardingAddress` empty and `DeliverToMailboxAndForward` False, so there was no mailbox-level forwarding.
- Every sign-in in the window resolved to the US. (Conditional Access CA003 was in report-only mode and would not have blocked foreign sign-ins.)
- Still to confirm in production: mailbox delegation, and any mail sent or deleted during the window.

## Containment (done)

| # | Action | Time (PST) | Why |
| --- | --- | --- | --- |
| 1 | Revoke sessions | 20:02:47 | Invalidates every refresh token issued before now, which ends the stolen session |
| 2 | Reset password | 20:03:10 | A reset alone does not end existing sessions, so it follows step 1 |
| 3 | Remove the second Authenticator | 20:04:18 | Stops the attacker from passing MFA with their own device |
| 4 | Delete inbox rule `.` | 20:05:33 | Payment emails reach the inbox again |
| 5 | Revoke Graph Explorer consent | 21:13:19 | Removes the app's ability to refresh tokens on her behalf |

## Recommendations

1. **Require MFA for all users, not only admins.** CA001 covers admins only, so the pivot sign-in was single-factor. Prefer phishing-resistant methods (passkeys, Windows Hello) and consider token protection, which binds tokens to the device against AiTM.
2. **Restrict user consent** to verified publishers with low-risk permissions, and turn on the admin consent workflow.
3. **Detections to build in Sentinel:**
   - an inbox rule that moves mail to RSS Feeds, Archive or Conversation History, or has a 1–2 character name;
   - a new MFA method registered within an hour of a sign-in from a new IP or device;
   - consent to an application by a non-admin.
4. **MFA re-registration through a verified process:** a Temporary Access Pass issued after confirming identity by phone or video, never "sign in and add it again".
5. **Restrict OneDrive and SharePoint "Anyone" links** (seen during the DLP test in the same window).
6. **Ask Finance to call the vendor** on a known phone number to confirm any payment or bank-detail change requested during the window.

## Limitations

- **Unified audit logging was not active in the new tenant.** It could not be enabled until Exchange Online finished its first-time setup (`InvalidOperationInDehydratedContextException`). It went live at about 22:45 UTC on Dec 18, before the exercise started.
- The Purview Audit portal search returned input errors, so audit data was searched and exported with `Search-UnifiedAuditLog` instead.
- **The attacker's `New-InboxRule` (02:45 UTC) never reached Sentinel OfficeActivity**, although the responder's `Remove-InboxRule` (04:05 UTC) did. The cause was not proven. Audit logging had been on for about four hours when the rule was created, so it was not simply switched off; the connector's feed was new, and Microsoft gives no guaranteed delivery time for the API behind it. Next step: query again after 24 hours and check the connector's health. The rule is evidenced from the unified audit log and `Get-InboxRule`. **Lesson:** an empty SIEM query is not proof that an event didn't happen, so always check the source system as well.
- The rule was created from the laptop session rather than the phone. Session correlation shows this, and in a real case it would point to the attacker's session.
- The tenant allows only Authenticator and passkeys (no SMS), so the attacker's method was simulated as a Microsoft Authenticator on a second phone.
- Graph Explorer, a verified Microsoft app, stood in for a malicious app. A real one would be an unverified look-alike requesting `Mail.Read` or `Mail.Send`.
- The pivot sign-in came from a US mobile network, so no location anomaly was produced.

## Escalation

In production: escalate to L2/IR immediately on confirmed persistence. Notify Finance (payment-fraud risk) and the user's manager. Preserve the audit exports before log retention expires.
