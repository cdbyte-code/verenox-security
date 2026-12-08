# Ticket: bcohen added to Domain Admins on VRX-DC01

**ID:** VRX-0002   **Severity:** High   **Status:** Closed
**Detected (UTC):** 2026-12-03 04:52:25 via saved search "New admin group members"
**Affected:** account `verenox\bcohen` (SID S-1-5-21-3467274416-1709195859-4233528894-1115); group Domain Admins; DC VRX-DC01 (192.168.100.11)
**Analyst:** L1 SOC analyst

## Summary
The domain account `bcohen` was added to Domain Admins by `Administrator` on VRX-DC01 and removed 12 seconds later. The change was a planned detection test, and the membership no longer exists. Closed as a benign true positive.

## Timeline (UTC)
| Time | Event | Source log |
| --- | --- | --- |
| 2026-12-03 04:52:25 | 4728: SID …-1115 added to Domain Admins by Administrator | Security on VRX-DC01 |
| 2026-12-03 04:52:37 | 4729: SID …-1115 removed from Domain Admins by Administrator | Security on VRX-DC01 |

## Evidence
Screenshot: `evidence/ticket-0002-group-change.png`.

```spl
index=wineventlog host=VRX-DC01 (EventCode=4728 OR EventCode=4729) Group_Name="Domain Admins"
| table _time, EventCode, Group_Name, Member_Security_ID, Subject_Account_Name
| sort _time
```

Resolve the SID on the DC:
```powershell
Get-ADUser -Identity S-1-5-21-3467274416-1709195859-4233528894-1115
```

## Analysis
FACT: 4728 at 04:52:25 and 4729 at 04:52:37 UTC show SID …-1115 added to and removed from Domain Admins by `Administrator`: the membership lasted 12 seconds.
FACT: the same add-and-remove pair appears on 2026-11-13 (20:27:25 to 20:27:36), an earlier run of the same test.
FACT: the group's full history in Splunk contains two other additions: SID …-500 (the built-in Administrator) on 2026-10-29 by `ANONYMOUS LOGON`, which matches domain controller promotion, and SID …-1108 on 2026-10-30 by `Administrator`, from the domain build.
JUDGMENT: authorised and reversed; 12 seconds of membership leaves no realistic room for misuse.
Verdict: Benign true positive: the detection correctly fired on a real privileged change that was authorised.

## Recommended action
- None for this change.
- Follow-up: resolve SID …-1108 with `Get-ADUser` and confirm it should still be a Domain Admin. Reviewing the group's full history is cheap and catches forgotten admins.

## Escalation
Not escalated: authorised and reversed.

## Closure notes
Any change to Domain Admins should always create a ticket, even when expected; the record is what proves it was authorised. This detection should stay noisy.
