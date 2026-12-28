# VRX-0101: Break-glass account sign-in

| Field | Value |
| --- | --- |
| **Severity** | High |
| **Status** | Closed |
| **Classification** | Benign positive (Defender determination: Security testing) |
| **Analyst** | Lab Admin |
| **Detected** | 2026-12-16 21:31 local time, by Sentinel analytics rule "Break-glass account sign-in" |
| **Affected** | Account `breakglass01@verenoxlab.onmicrosoft.com`; source IP: owner's home IP (redacted) |
| **MITRE ATT&CK** | TA0001 Initial Access, TA0004 Privilege Escalation; T1078 Valid Accounts |

> This activity was generated deliberately in a lab tenant to test the detection.

## Summary

The emergency access (break-glass) account signed in to Office 365 twice within three minutes. The sign-ins were a planned test by the lab owner, from the owner's own IP address. The account made no directory changes. The analytics rule worked as designed: it raised the alerts and grouped them into one incident about 7 minutes after the first sign-in.

## Timeline (local time, 2026-12-16)

| Time | Event | Source |
| --- | --- | --- |
| 21:24 | First sign-in by breakglass01 to Office 365 (first activity). No MFA challenge: the account is excluded from all Conditional Access policies by design. | SigninLogs |
| 21:27 | Last sign-in activity by breakglass01 | SigninLogs |
| 21:31 | Incident 1 "Break-glass account sign-in" created, severity High (2 alerts grouped into 1 incident) | Sentinel analytics rule |
| 21:31–21:41 | Assigned to Lab Admin, status Open; entities and follow-up queries reviewed | Defender incident queue |
| 21:41 | Closed as Benign positive / Security testing | Defender incident queue |

**Time to detect:** about 7 minutes from first sign-in to incident (rule runs every 10 minutes and looks back 1 hour).

## Evidence

**Detection rule query**

```kusto
SigninLogs
| where UserPrincipalName startswith "breakglass"
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType
```

**Follow-up 1: did the account change anything?**

```kusto
AuditLogs
| where TimeGenerated > ago(1d)
| where tostring(InitiatedBy.user.userPrincipalName) startswith "breakglass"
| project TimeGenerated, OperationName, TargetResources
```

Result: no actions by breakglass01.

**Follow-up 2: every break-glass sign-in in the window**

```kusto
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName startswith "breakglass"
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, ConditionalAccessStatus
```

Result: only the test sign-ins, all from the owner's IP.

**Screenshots**

- `evidence/sentinel-rule.png`: the analytics rule settings
- `evidence/sentinel-incident.png`: incident assigned, status Open, severity High
- `evidence/sentinel-entities.png`: account and IP entities (IP blurred)
- `evidence/breakglass-followup.png`: both follow-up queries
- `evidence/sentinel-closed.png`: closed incident with classification and closing notes

## Analysis

**FACT:** breakglass01 signed in successfully at 21:24 and 21:27 from a single IP that matches the lab owner's public IP. AuditLogs shows no operations initiated by the account. No MFA was requested, which matches the account's exclusion from Conditional Access.

**FACT:** the rule produced 2 alerts, and alert grouping (matching entities, 5-hour window) combined them into 1 incident, as designed.

**JUDGMENT:** this is expected test activity with no sign of misuse.

## Verdict

**Benign positive.** The detection fired correctly on a real break-glass sign-in, and the sign-in was expected. It is not a false positive, because the rule matched exactly the activity it was built to catch.

## Recommended action (production)

1. Confirm with the account owner that the sign-in was authorised and why.
2. Rotate the break-glass password after any use and return the credentials to the safe.
3. Review AuditLogs for the full session, as done above.
4. If the use was not authorised, treat the account as compromised: revoke sessions, reset credentials and escalate to L2 immediately.

## Escalation

None needed. Closed at L1 as a planned test.
