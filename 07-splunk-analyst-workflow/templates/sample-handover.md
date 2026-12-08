# Shift handover: 2026-12-07, end of shift

**Outgoing analyst:** L1 analyst   **Incoming analyst:** next shift

> Sample handover from the Verenox lab. Activity on internal hosts was generated deliberately for detection testing; the phishing email is a public sample. All times UTC.

## Open tickets
| ID | Title | Severity | Status | Next step | Owner |
| --- | --- | --- | --- | --- | --- |
| VRX-0001 | Brute force on `mpatel`: 5 failures, lockout, then success after unlock | High | Escalated | L2 to confirm with the user and check who unlocked the account (4767); reset password if not recognised | L2 |

## Closed this shift
| ID | Title | Verdict |
| --- | --- | --- |
| VRX-0002 | `bcohen` added to Domain Admins on VRX-DC01 | Benign true positive: planned test, membership removed |
| VRX-0003 | New service `LabTestSvc` on DESKTOP-45T2SF6 | Benign true positive: planned test, service deleted |
| VRX-0004 | Local account `splunktest` added to Administrators | Benign true positive: planned test, account deleted |
| VRX-0005 | IDS alert, Splunk REST API (CVE-2018-11409) | False positive: analyst's own browser on VRX-DC01 and DESKTOP-45T2SF6 |
| VRX-0006 | SSH attempts with invalid usernames on ubuntu-endpoint | True positive, blocked by key-only SSH |
| VRX-0007 | Phishing email impersonating FTX | Phishing; no evidence of clicks |

## What changed this shift
- Tuned Detections 1, 3 and 5: computer accounts (`$`) excluded, target account taken from `mvindex(Account_Name, -1)`, and `*\powershell.exe` anchored so the Splunk forwarder's own helper no longer matches.
- Tuned Detection 2 to privileged groups only.
- Dashboard **Verenox SOC: what needs attention** rebuilt with the tuned searches.
- Index lag checked: 0–5 minutes on all Windows hosts. Windows runs Pacific Time; Splunk shows UTC.

## Watch items
- **`mpatel`:** any logon from a host other than DESKTOP-45T2SF6 before L2 closes VRX-0001 → raise to Critical.
- **Phishing indicators (VRX-0007):** any DNS lookup or connection to `kif[.]re[.]kr` with a `returnurl=` parameter, or to `taurus-online[.]ch` → open a ticket and treat the user as possibly compromised.
- **New local accounts:** VRX-0004 showed that a create-then-delete within milliseconds is a password-policy rollback, not a second account. Any other new local account → open a ticket.

## Known noise
| Alert | Why it's noise | Tuning idea |
| --- | --- | --- |
| `ET WEB_SPECIFIC_APPS Splunk Enterprise … (CVE-2018-11409)` | 183 alerts, all from the analyst browsing Splunk Web on VRX-DC01 and DESKTOP-45T2SF6 | Suppress for the two admin hosts |
| `SURICATA HTTP Response excessive header repetition` | ~885 per week; protocol anomaly, no attack pattern | Lower priority or suppress |
| Shells from `CompatTelRunner.exe` and `silcollector.cmd` | Windows telemetry and Software Inventory Logging | Add to known-benign parents |
| Failed logons for `DESKTOP-45T2SF6$` | Computer account retries | Already excluded |

## Questions for next shift
- Has L2 reached `mpatel` about VRX-0001?
- Should the CVE-2018-11409 signature be suppressed for admin hosts, or kept and documented?
