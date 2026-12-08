# Ticket: New local account splunktest added to Administrators

**ID:** VRX-0004   **Severity:** Medium   **Status:** Closed
**Detected (UTC):** 2026-12-03 05:08:09 via saved search "New admin group members"
**Affected:** host DESKTOP-45T2SF6 (192.168.100.30); local account `splunktest` (SID S-1-5-21-827445048-543217877-3137855196-1006); account `labadmin`
**Analyst:** L1 SOC analyst

## Summary
`labadmin` created a local account, `splunktest`, on DESKTOP-45T2SF6 and added it to the local Administrators group. The first creation attempt was rolled back after 7 milliseconds (password rejected by policy); the second succeeded. The account was deleted 2 minutes 50 seconds after it was made an administrator. The change matches the planned lab test. Closed as a benign true positive.

## Timeline (UTC)
| Time | Event | Source log |
| --- | --- | --- |
| 2026-12-03 05:06:43.192 | 4728: SID …-1005 added to built-in `None` group (automatic on creation) | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:06:43.194 | 4720: `splunktest` created (SID …-1005) by `labadmin` | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:06:43.201 | 4726: `splunktest` deleted, **7 ms later** | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:07:42.991 | 4728: SID …-1006 added to `None` | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:07:42.992 | 4720: `splunktest` created again (SID …-1006) by `labadmin` | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:07:43.029 | 4732: SID …-1006 added to `Users` (automatic) | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:08:09.317 | 4732: SID …-1006 added to **Administrators** by `labadmin` | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:09:31.788 | 4726: `splunktest` deleted by `labadmin` | Security on DESKTOP-45T2SF6 |

## Evidence
Screenshot: `evidence/ticket-0004-local-admin.png`.

```spl
index=wineventlog earliest="12/03/2026:00:00:00" host=DESKTOP-45T2SF6 (EventCode=4720 OR EventCode=4726 OR EventCode=4728 OR EventCode=4732)
| table _time, EventCode, Account_Name, Group_Name, Member_Security_ID, Subject_Account_Name
| sort _time
```

## Analysis
FACT: `labadmin` created `splunktest` twice. The first (SID …-1005) was deleted 7 ms after creation; the second (SID …-1006) was kept, added to Administrators at 05:08:09, and deleted at 05:09:31.
FACT: the host enforces a password policy that rejects short passwords; `net user /add` with a 13-character password failed against it during earlier testing.
JUDGMENT: the 7 ms create-then-delete is Windows rolling back an account whose password failed the policy, not a separate account. This explains the two `None`-group additions. The password policy is visible in the logs as a control that worked.
FACT: the change matches the planned lab test on 2026-12-03.
Verdict: Benign true positive.

## Recommended action
- None: the account was deleted at 05:09:31.
- Confirm no other unexpected local accounts exist: `Get-LocalUser`.

## Escalation
Not escalated: authorised and reversed.

## Closure notes
Same events, different verdict: without a change record, a new local admin would be escalated as possible persistence (MITRE T1136.001 Create Local Account, T1098 Account Manipulation). Lesson: an account created and deleted within milliseconds is a rollback, not two accounts; read the timing before counting events.
