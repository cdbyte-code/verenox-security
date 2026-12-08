# Ticket: Password guessing against mpatel, account lockout, then successful logon

**ID:** VRX-0001   **Severity:** High   **Status:** Escalated
**Detected (UTC):** 2026-12-03 05:02:34 via scheduled alert "Brute force then success"
**Affected:** account `verenox\mpatel`; host DESKTOP-45T2SF6 (192.168.100.30); DC VRX-DC01 (192.168.100.11)
**Analyst:** L1 SOC analyst

## Summary
Five failed interactive logons for `mpatel` on DESKTOP-45T2SF6 within 16 seconds were followed by a sixth attempt that the DC rejected because the account was locked out. Fourteen minutes later the account logged on successfully. The lockout policy stopped the guessing; the later success most likely followed an administrator unlock. This activity was generated deliberately in the lab to test Detection 5.

## Timeline (UTC)
| Time | Event | Source log |
| --- | --- | --- |
| 2026-12-03 04:47:54 | 4625 failed logon, Logon Type 2 (interactive), mpatel | Security on DESKTOP-45T2SF6 |
| 2026-12-03 04:48:03 | 4771 Kerberos pre-auth failed, code `0x18` (bad password), client 192.168.100.30 | Security on VRX-DC01 |
| 2026-12-03 04:47:59 – 04:48:10 | 4 more 4625 failures (5 in total) | Security on DESKTOP-45T2SF6 |
| 2026-12-03 04:48:10 – 04:48:26 | 4 more 4771 failures, code `0x18` (5 in total) | Security on VRX-DC01 |
| 2026-12-03 04:48:30 | 4771, code `0x12` (credentials revoked: **account locked out**) | Security on VRX-DC01 |
| 2026-12-03 05:01:40 | 4771, code `0x12`: logon attempted while still locked | Security on VRX-DC01 |
| 2026-12-03 05:02:34 | 4624 successful logon, Logon Type 2, mpatel | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:02:42 – 05:02:43 | 2 × 4624, Logon Type 3 (network) from 192.168.100.30 | Security on VRX-DC01 |

## Evidence
Detection: "Brute force then success" (see `searches/detections.md`). Screenshots: `evidence/ticket-0001-timeline_1.png` to `_4.png`, `evidence/ticket-0001-dc-kerberos.png`, `evidence/ticket-0001-counts.png`.

```spl
index=wineventlog (EventCode=4625 OR EventCode=4624)
| eval target_account=mvindex(Account_Name, -1)
| search target_account="mpatel"
| table _time, host, EventCode, Logon_Type, Source_Network_Address
| sort _time
```

```spl
index=wineventlog host=VRX-DC01 EventCode=4771 mpatel
| table _time, Account_Name, Client_Address, Failure_Code
| sort _time
```

To confirm the lockout and unlock (events 4740 and 4767 on the DC):
```spl
index=wineventlog host=VRX-DC01 (EventCode=4740 OR EventCode=4767) mpatel
| table _time, EventCode, Account_Name, Subject_Account_Name
```

## Analysis
FACT: 5 × 4625 (Logon Type 2) for mpatel on DESKTOP-45T2SF6 between 04:47:54 and 04:48:10 UTC, and 5 matching Kerberos failures (4771, `0x18`) on the DC.
FACT: the 6th attempt at 04:48:30 returned `0x12`, meaning the account was locked out; another attempt at 05:01:40 was still refused.
FACT: the first success (4624, type 2) came at 05:02:34, 14 minutes after the last failure.
FACT: DC and workstation timestamps for the same attempts differ by about 9 seconds, a small clock offset between the two hosts.
FACT: across all lab history, mpatel has 14 failures and 93 successes. Most successes are routine network logons (type 3) to the DC from the workstation, and the same 5-failures-then-lockout pattern also appears in an earlier test on 2026-11-13.
JUDGMENT: the account lockout policy stopped the guessing; the success did not come from a guess but after the account was unlocked, most likely by an administrator. In production I would still treat this as a possible compromise until the user confirms they made the attempts and the unlock was requested.
Verdict: True positive (lab-generated); the lockout control worked.

## Recommended action
- Confirm with the user that they made the failed attempts and requested the unlock.
- Check who unlocked the account (4767) and whether it was through the normal helpdesk process.
- If not confirmed: force a password reset, sign out all sessions, and review the account's activity after 05:02:34.

## Escalation
Escalated to L2: a success after repeated failures meets the escalation criteria in `sops/brute-force-sop.md`. L1 cannot confirm with the user or reset the password.

## Closure notes
The detection worked, and so did the account lockout policy. Improvement: Detection 5 counts successes at any time in the window. Excluding successes that follow a 4767 unlock, or requiring the success within a few minutes of the last failure, would separate "guess succeeded" from "user got unlocked".
