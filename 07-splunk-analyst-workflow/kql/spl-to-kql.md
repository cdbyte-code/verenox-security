# SPL to KQL: Five Detections Translated

The same five Windows detections written in Splunk's SPL and in KQL (Kusto Query Language, used by Microsoft Sentinel and Defender). The SPL versions are the tuned searches from [../searches/detections.md](../searches/detections.md), run against the lab's Splunk. The KQL versions target Sentinel's `SecurityEvent` table and carry the same tuning.

**Status key:** *Executed* = run against real data and returned results. *Translated, not executed* = written and checked for syntax, but no `SecurityEvent` data was available to run it on.

## Cheat sheet

| Idea | SPL | KQL |
|---|---|---|
| Pick the data | `index=wineventlog` | `SecurityEvent` |
| Filter | `EventCode=4625` | `\| where EventID == 4625` |
| Several values | `(EventCode=4728 OR EventCode=4732)` | `\| where EventID in (4728, 4732)` |
| Value in a list | `Group_Name IN ("A", "B")` | `\| where TargetUserName in ("A", "B")` |
| Count by | `\| stats count by X` | `\| summarize count() by X` |
| Distinct count | `dc(X)` | `dcount(X)` |
| Conditional count | `count(eval(EventCode=4625))` | `countif(EventID == 4625)` |
| Choose columns | `\| table a, b` | `\| project a, b` |
| Sort | `\| sort - count` | `\| order by count_ desc` |
| Time buckets | `\| timechart span=15m count` | `\| summarize count() by bin(TimeGenerated, 15m)` |
| Time range | time picker | `\| where TimeGenerated > ago(7d)` |
| Ends with | `X="*\\cmd.exe"` | `X endswith @"\cmd.exe"` |
| Does not end with | `NOT X="*$"` | `X !endswith "$"` |
| Does not contain | `NOT X="*Splunk*"` | `X !contains "Splunk"` |

The pipeline idea is the same in both: start with data, then each `|` narrows or reshapes it. The main differences are that KQL names the table first, uses `==` for comparison, and is case-sensitive for column names.

**One difference that simplifies tuning:** Splunk's Windows add-on puts *both* accounts from a logon event into one multi-value `Account_Name` field, so the SPL needs `mvindex(Account_Name, -1)` to pick the target. Sentinel's `SecurityEvent` already splits them into `SubjectAccount` and `TargetAccount`, so the KQL just uses `TargetAccount`.

---

## 1. Failed logons by account

**SPL** (Executed)
```spl
index=wineventlog EventCode=4625
| eval target_account=mvindex(Account_Name, -1)
| search NOT target_account="*$"
| stats count, dc(Source_Network_Address) as sources by target_account
| sort - count
```

**KQL** (Translated, not executed)
```kql
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4625
| where TargetAccount !endswith "$"
| summarize count(), sources = dcount(IpAddress) by TargetAccount
| order by count_ desc
```

**Notes:** `stats count by` became `summarize count() by`, and KQL names the result column `count_`, so the sort refers to that. The SPL's `mvindex` step disappears because `TargetAccount` is already its own column. Excluding computer accounts (`$`) became `!endswith "$"`. `dcount()` is an estimate, accurate enough at lab scale.

## 2. Privileged group membership added

**SPL** (Executed)
```spl
index=wineventlog (EventCode=4728 OR EventCode=4732) Group_Name IN ("Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins")
| table _time, host, Group_Name, Member_Name, Member_Security_ID, Subject_Account_Name
```

**KQL** (Translated, not executed)
```kql
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4728, 4732)
| where TargetUserName in ("Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins")
| project TimeGenerated, Computer, GroupName = TargetUserName, MemberName, MemberSid, ChangedBy = SubjectUserName
```

**Notes:** the `OR` list became `in (...)`, and so did the privileged-group allowlist that removes the automatic `None` and `Users` additions. A quirk: for group events, `SecurityEvent` stores the **group** in `TargetUserName`, so `project` renames it to `GroupName`. As in Splunk, a local member often appears only as a SID, so `MemberSid` is kept. `_time` and `host` become `TimeGenerated` and `Computer`.

## 3. Shell launches with command line

**SPL** (Executed)
```spl
index=wineventlog EventCode=4688 (New_Process_Name="*\\powershell.exe" OR New_Process_Name="*\\cmd.exe") NOT Creator_Process_Name="*SplunkUniversalForwarder*"
| table _time, host, Creator_Process_Name, New_Process_Name, Process_Command_Line
```

**KQL** (Translated, not executed)
```kql
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4688
| where NewProcessName endswith @"\powershell.exe" or NewProcessName endswith @"\cmd.exe"
| where ParentProcessName !contains "SplunkUniversalForwarder"
| project TimeGenerated, Computer, ParentProcessName, NewProcessName, CommandLine
```

**Notes:** the leading wildcard became `endswith`. The backslash matters in both languages: without it, `powershell.exe` also matches `splunk-powershell.exe`, which flooded the first SPL version. `@"..."` is a KQL *verbatim string*, where a backslash is just a backslash, the same job `\\` does in SPL. `NOT ...` became `!contains`. Field names map directly: `Creator_Process_Name` → `ParentProcessName`, `Process_Command_Line` → `CommandLine`. In Sentinel the forwarder exclusion would be replaced by whatever agent the environment runs, since there would be no Splunk forwarder.

## 4. Brute force then success

**SPL** (Executed)
```spl
index=wineventlog (EventCode=4625 OR EventCode=4624)
| eval target_account=mvindex(Account_Name, -1)
| search NOT target_account="*$"
| stats count(eval(EventCode=4625)) as fails, count(eval(EventCode=4624)) as successes by target_account
| where fails >= 5 AND successes >= 1
```

**KQL** (Translated, not executed)
```kql
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4625, 4624)
| where TargetAccount !endswith "$"
| summarize fails = countif(EventID == 4625), successes = countif(EventID == 4624) by TargetAccount
| where fails >= 5 and successes >= 1
```

**Notes:** this is the clearest win for KQL. SPL's `count(eval(...)) as x` becomes the shorter `x = countif(...)`, and `AND` becomes lowercase `and`. The logic is identical: count failures and successes per account, then keep accounts with both. Neither version checks that the success came *after* the failures, or whether the account was unlocked in between; in the lab, the lockout policy stopped the guessing and the success followed an unlock. A production rule would compare timestamps (in KQL, for example with `arg_max()` or `row_window_session()`).

## 5. Failed logons over time

**SPL** (Executed)
```spl
index=wineventlog EventCode=4625
| eval target_account=mvindex(Account_Name, -1)
| search NOT target_account="*$"
| timechart span=15m count
```

**KQL** (Translated, not executed)
```kql
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4625
| where TargetAccount !endswith "$"
| summarize count() by bin(TimeGenerated, 15m)
| render timechart
```

**Notes:** SPL has a dedicated `timechart` command. KQL builds the same thing from parts: `bin()` rounds each timestamp down to a 15-minute bucket, `summarize` counts per bucket, and `render timechart` draws it. Because any `summarize` can be binned by time, KQL's charts are more flexible than SPL's. The same computer-account filter keeps machine noise off the chart.
