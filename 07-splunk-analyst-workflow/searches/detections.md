# Detections

Six Splunk detections for a small Windows domain (one DC, one workstation) and a Linux host running Suricata. Each was tested against deliberately generated lab activity, then tuned to remove the false positives that appeared on first run.

| # | Detection | Log source | MITRE ATT&CK | Dashboard chart | Tested in |
|---|---|---|---|---|---|
| 1 | Failed logons by account | Windows Security 4625 | T1110 Brute Force | Bar | [VRX-0001](../tickets/VRX-0001-brute-force-mpatel.md) |
| 2 | New admin group members | Windows Security 4728, 4732 | T1098 Account Manipulation | Table | [VRX-0002](../tickets/VRX-0002-domain-admins-bcohen.md), [VRX-0004](../tickets/VRX-0004-local-admin-splunktest.md) |
| 3 | Shell launches with command line | Windows Security 4688 | T1059.001 PowerShell, T1059.003 Windows Command Shell | Table | [VRX-0003](../tickets/VRX-0003-new-service-labtestsvc.md) |
| 4 | Suricata alerts by signature | Suricata `eve.json` | Varies by signature | Bar | [VRX-0005](../tickets/VRX-0005-ids-splunk-cve-alert.md) |
| 5 | Brute force then success | Windows Security 4625, 4624 | T1110 Brute Force, T1078 Valid Accounts | Table | [VRX-0001](../tickets/VRX-0001-brute-force-mpatel.md) |
| 6 | New service installed | Windows System 7045 | T1543.003 Windows Service | Table | [VRX-0003](../tickets/VRX-0003-new-service-labtestsvc.md) |

---

## 1. Failed logons by account

**Detects:** password guessing against one or more accounts.
**Log source:** Windows Security, event 4625 (failed logon).

**Query:**
```spl
index=wineventlog EventCode=4625
| eval target_account=mvindex(Account_Name, -1)
| search NOT target_account="*$"
| stats count, dc(Source_Network_Address) as sources by target_account
| sort - count
```

**Known false positives:** user typos; stale saved passwords on a phone or mapped drive (many failures from one source, at regular intervals).

**Tuning:**
- Logon events carry **two** `Account_Name` values: the subject (who requested the logon, often the computer itself) and the target (the account that failed). `mvindex(Account_Name, -1)` takes the last value, the target.
- Computer accounts end in `$` and fail logons routinely, so they are excluded. On first run, `DESKTOP-45T2SF6$` was the top result.
- Filtering with `NOT Account_Name="*$"` *before* extracting the target removed every interactive failure, because the subject value was the computer account. Filter on the extracted field instead.

**What I'd do next:** check the source IPs; look for a following 4624 success (Detection 5).

## 2. New admin group members

**Detects:** an account added to a privileged group, a common persistence and privilege-escalation step.
**Log source:** Windows Security, events 4728 (domain global group) and 4732 (local group).

**Query:**
```spl
index=wineventlog (EventCode=4728 OR EventCode=4732) Group_Name IN ("Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins")
| table _time, host, Group_Name, Member_Name, Member_Security_ID, Subject_Account_Name
```

**Known false positives:** approved admin changes (check against a change record).

**Tuning:**
- Creating any local user also adds it to the built-in `None` and `Users` groups, which logs 4728/4732. The query now allowlists only privileged groups.
- `Member_Name` is empty for these events; the member is recorded as a SID, so `Member_Security_ID` is included. Resolve it with `Get-ADUser -Identity <SID>` for a domain account, or `Get-LocalUser -SID <SID>` on the host for a local one.

- An account created and deleted within milliseconds (4720 then 4726) is Windows rolling back a password-policy failure, not a second account (seen in VRX-0004).

**What I'd do next:** confirm the change was approved; if not, remove the membership, then review what the account did after being added.

## 3. Shell launches with command line

**Detects:** `powershell.exe` and `cmd.exe` launches, with the full command line for context.
**Log source:** Windows Security, event 4688 (process creation; command-line auditing enabled by policy).

**Query:**
```spl
index=wineventlog EventCode=4688 (New_Process_Name="*\\powershell.exe" OR New_Process_Name="*\\cmd.exe") NOT Creator_Process_Name="*SplunkUniversalForwarder*"
| table _time, host, Creator_Process_Name, New_Process_Name, Process_Command_Line
```

**Known false positives (benign parents):**
- `CompatTelRunner.exe`: Microsoft compatibility telemetry.
- `svchost.exe` running `silcollector.cmd`: Software Inventory Logging on Windows Server.
- `explorer.exe`: a user opening a shell by hand.

**Tuning:**
- The first version matched `"*powershell.exe"`, which also matches `splunk-powershell.exe`. Every result was the forwarder's own helper process. Anchoring on the backslash (`*\\powershell.exe`) and excluding the forwarder as a parent fixed it.

**What I'd do next:** look at the parent process first. A shell started by Word, Excel, a browser or a web server process is suspicious; a shell started by a known management tool usually isn't.

## 4. Suricata alerts by signature

**Detects:** network attacks and suspicious traffic seen by the IDS.
**Log source:** Suricata `eve.json` on `ubuntu-endpoint`, sourcetype `suricata`.

**Query (report):**
```spl
index=ids sourcetype=suricata event_type=alert
| stats count by alert.signature, src_ip, dest_ip
| sort - count
```

**Query (dashboard panel):**
```spl
index=ids sourcetype=suricata event_type=alert
| stats count by alert.signature
| sort - count
| head 10
```

**Known false positives:**
- `ET WEB_SPECIFIC_APPS Splunk Enterprise Server Information Disclosure via REST API (CVE-2018-11409)`: fired 183 times, all to `192.168.100.12:8000` from the two hosts where the analyst uses Splunk Web (VRX-DC01 and DESKTOP-45T2SF6). See ticket VRX-0005.
- `SURICATA HTTP Response excessive header repetition`: the noisiest signature (~885 in a week); protocol-anomaly noise rather than an attack.

**Tuning:** the dashboard counts by signature only, because charting `src_ip` and `dest_ip` as extra series made the bar chart unreadable. Candidates for suppression: the Splunk CVE signature when the source is an internal admin host.

**What I'd do next:** look up the signature's rule, then pivot on `src_ip` and `dest_ip` to see whether the traffic is expected.

## 5. Brute force then success

**Detects:** repeated failed logons followed by a successful one, suggesting a guessed password.
**Log source:** Windows Security, events 4625 and 4624.

**Query:**
```spl
index=wineventlog (EventCode=4625 OR EventCode=4624)
| eval target_account=mvindex(Account_Name, -1)
| search NOT target_account="*$"
| stats count(eval(EventCode=4625)) as fails, count(eval(EventCode=4624)) as successes by target_account
| where fails >= 5 AND successes >= 1
```

**Known false positives:** a user who forgot their password, retried, then reset it or remembered it.

**Tuning:**
- Computer accounts (ending in `$`) log hundreds of successful logons a day and occasional failures, so `DESKTOP-45T2SF6$` matched on first run. Excluded.
- Uses the target account (`mvindex(Account_Name, -1)`) for the same reason as Detection 1.
- Limitation: the query doesn't check that the success came *after* the failures, or whether the account was unlocked in between. In VRX-0001 the lockout policy stopped the guessing and the success followed an unlock (event 4767). A production version would compare timestamps (for example, with `streamstats` or `transaction`) and exclude successes that follow a 4767 unlock.

**Lab result:** fired for `mpatel` (5 failures, then success). The DC's Kerberos events showed code `0x12` (account locked out) after the 5th failure, so the lockout policy had stopped the guessing before the success.

**Scheduled alert:** runs every 15 minutes; triggers when results > 0; action: Add to Triggered Alerts.

**What I'd do next:** escalate. Force a password reset, review the account's activity after the success, and check for new group memberships (Detection 2).

## 6. New service installed

**Detects:** a new Windows service, a common way to persist or run code as SYSTEM.
**Log source:** Windows System, event 7045.

**Query:**
```spl
index=wineventlog source="WinEventLog:System" EventCode=7045
| table _time, host, Service_Name, Service_File_Name, Service_Account
```

**Known false positives:** software installs and updates (drivers, agents, updaters).

**Tuning:** none needed; this event is rare in a small environment. In production, allowlist known installers by `Service_File_Name` path.

**Gap found:** 7045 doesn't record who created the service, so VRX-0003 had to infer the creator from nearby 4688 process events. Enabling event 4697 ("A service was installed in the system", Security log, "Audit Security System Extension" policy) would record the account directly.

**What I'd do next:** check where the binary lives. A service running from `C:\Users\...`, `C:\ProgramData\...` or a temp folder, or running as `LocalSystem` with an unexpected binary, is suspicious. Get the file's hash and check it.

---

## Lessons from tuning

- **Run every detection against real data before trusting it.** Four of six needed changes after their first run.
- **Wildcards over-match.** `*powershell.exe` matched a Splunk process; anchor on the path separator.
- **Windows logon events have two accounts.** Know which one you're filtering.
- **Machines are noisy.** Computer accounts (`$`) and system processes cause most false positives.
- **Count isn't severity.** The noisiest Suricata signature was harmless; the meaningful alerts were the rare ones.
- **Hardened hosts log attacks differently.** With key-only SSH, brute force appears as `Invalid user` and `[preauth]` lines in `auth.log`, never `Failed password` (VRX-0006). A Linux brute-force detection, the obvious seventh, must search for all three patterns.
