# Ticket: New service LabTestSvc on DESKTOP-45T2SF6

**ID:** VRX-0003   **Severity:** Medium   **Status:** Closed
**Detected (UTC):** 2026-12-03 05:09:09 via saved search "New service installed"
**Affected:** host DESKTOP-45T2SF6 (192.168.100.30); service `LabTestSvc`; account `labadmin`
**Analyst:** L1 SOC analyst

## Summary
A new service, `LabTestSvc`, was installed on DESKTOP-45T2SF6 to run `C:\Windows\System32\notepad.exe` as `LocalSystem`. Services running as SYSTEM are a common persistence method, so the creator and binary were checked before closing. Process logs show `labadmin` working in PowerShell 24 seconds before the install and deleting the service 56 seconds after it. The binary is standard Windows Notepad. Closed as a benign true positive.

## Timeline (UTC)
| Time | Event | Source log |
| --- | --- | --- |
| 2026-12-03 05:08:45 | 4688 by `labadmin`: `powershell.exe -NoProfile -Command "whoami; hostname"` | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:08:45 | 4688 by `labadmin`: `whoami.exe` | Security on DESKTOP-45T2SF6 |
| 2026-12-03 05:09:09 | 7045: service `LabTestSvc` installed, file `C:\Windows\System32\notepad.exe` | System on DESKTOP-45T2SF6 |
| 2026-12-03 05:10:05 | 4688 by `labadmin`: `sc.exe delete LabTestSvc` | Security on DESKTOP-45T2SF6 |

## Evidence
Screenshot: `evidence/ticket-0003-new-service.png`.

```spl
index=wineventlog host=DESKTOP-45T2SF6 ((source="WinEventLog:System" EventCode=7045 Service_Name="LabTestSvc") OR (EventCode=4688 (Process_Command_Line="*LabTestSvc*" OR Process_Command_Line="*whoami*")))
| table _time, EventCode, Account_Name, Service_Name, Service_File_Name, Process_Command_Line
| sort _time
```

## Analysis
FACT: 7045 shows `LabTestSvc` installed at 05:09:09 UTC with binary `C:\Windows\System32\notepad.exe`, running as `LocalSystem`.
FACT: 7045 doesn't record who created a service. The surrounding 4688 events show `labadmin` active in PowerShell at 05:08:45 and running `sc.exe delete LabTestSvc` at 05:10:05, so the service existed for 56 seconds.
FACT: the binary is in the standard Windows system folder, not a user, temp or ProgramData path.
FACT: the same create-and-delete sequence appears on 2026-11-13 (install 20:28:30, delete 20:30:50), an earlier run of the test.
JUDGMENT: created and removed by `labadmin` during planned testing; the binary is legitimate.
Verdict: Benign true positive.

## Recommended action
- None: the service was deleted at 05:10:05.
- In production: hash the binary and compare it with Microsoft's, and confirm the change with `labadmin`.

## Escalation
Not escalated: authorised test, legitimate binary, already removed.

## Closure notes
Gap found: 7045 has no "created by" field, so the creator had to be inferred from nearby process events. Enabling event 4697 ("A service was installed in the system", Security log, "Audit Security System Extension" policy) would record the creating account directly.
