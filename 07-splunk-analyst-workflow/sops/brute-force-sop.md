# SOP: Brute-force logon attempts

## Purpose
Handle alerts for repeated failed logons against a Verenox account, on Windows or Linux.

## Trigger
- Saved search **Brute force then success** returns a result (scheduled alert, every 15 minutes).
- Saved search **Failed logons by account** shows 5 or more failures for one account.
- Repeated `Invalid user` or `Failed password` lines for one source in `index=linux sourcetype=linux_secure`.

## Severity and SLA
| Situation | Severity |
|---|---|
| Failures only, no success | **Low** |
| Failures followed by a success | **High** |
| Success on a privileged account (Domain Admins, Administrators) | **Critical** |

See [severity-and-sla.md](severity-and-sla.md) for response times.

## Triage steps

1. **Record the basics** in a new ticket: account, source IP(s), host, and time window of the failures.

2. **Count the failures and sources** for that account:
   ```spl
   index=wineventlog EventCode=4625
   | eval target_account=mvindex(Account_Name, -1)
   | search target_account="<account>"
   | stats count, values(Source_Network_Address) as sources, min(_time) as first, max(_time) as last by host
   | convert ctime(first) ctime(last)
   ```

3. **Look for a success after the failures:**
   ```spl
   index=wineventlog (EventCode=4625 OR EventCode=4624)
   | eval target_account=mvindex(Account_Name, -1)
   | search target_account="<account>"
   | table _time, host, EventCode, Logon_Type, Source_Network_Address
   | sort _time
   ```
   A 4624 after the last 4625 is the key fact.

4. **Check the domain controller's view** (Kerberos pre-authentication failures):
   ```spl
   index=wineventlog host=VRX-DC01 EventCode=4771 "<account>"
   | table _time, Account_Name, Client_Address, Failure_Code
   ```
   Read the `Failure_Code`: `0x18` = wrong password; `0x12` = credentials revoked, which means the account is **locked out** or disabled. A run of `0x18` followed by `0x12` shows the lockout policy stopped the guessing. DC and workstation timestamps for the same attempt can differ by a few seconds of clock offset.

   **Check for a lockout and an unlock** before judging any later success:
   ```spl
   index=wineventlog host=VRX-DC01 (EventCode=4740 OR EventCode=4767) "<account>"
   | table _time, EventCode, Account_Name, Subject_Account_Name
   ```
   4740 = account locked out; 4767 = account unlocked, and `Subject_Account_Name` shows who unlocked it.

5. **If there was a success, check what happened next:** other hosts the account logged on to, new group memberships (Detection 2), new services (Detection 6).
   ```spl
   index=wineventlog "<account>" earliest=<time of success>
   | stats count by host, EventCode
   ```

6. **Linux variant:** for SSH, search the source and the usernames tried. On a host with key-only SSH, attacks appear as `Invalid user` and `[preauth]` lines and never as `Failed password`, so always search all three:
   ```spl
   index=linux sourcetype=linux_secure ("Failed password" OR "Invalid user" OR "preauth")
   | rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
   | stats count, values(user) as users by host, src_ip
   ```
   Then search for `Accepted password` or `Accepted publickey` from the same `src_ip`.

7. **Identify the source:** is the IP a known Verenox device (see the IP table)? Internal or external?

## Decision criteria

| Verdict | When |
|---|---|
| **False positive** | One known source, a handful of failures, then stops; no success, or a success from the user's own device right after (typo, stale saved password) |
| **True positive, contained** | Many failures, several usernames or sources, no success (attack blocked by password strength, lockout or key-only SSH) |
| **Escalate** | Any success after 5+ failures; any failures against a privileged account from an unknown source |

A success that comes **after a lockout and an unlock** is not proof the password was guessed, but it still escalates: confirm with the user that they made the attempts and requested the unlock, and check who performed the unlock (4767).

## Escalation
Escalate to L2 with a ticket containing the account, sources, a timeline of failures and the success, and every query used. Recommend:
- force a password reset and sign out all sessions
- review the account's activity after the success
- block the source IP if external

## Closure
Record the verdict, the evidence, and any tuning idea (for example, "exclude service account X, which retries with an old password every 5 minutes") in the ticket.
