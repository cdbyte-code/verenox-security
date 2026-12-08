# Splunk SIEM and Analyst Workflow

A SIEM built in a lab environment for the fictional company Verenox Aerospace Supply, then used the way a SOC analyst would use it: detections, a dashboard, procedures, tickets and investigations. All users, hosts and data are synthetic, and all test activity was generated deliberately.

## Problem
Verenox's logs lived on individual machines, so a failed logon on a workstation could not be connected to the matching event on the domain controller without logging in to each one. The company needed central collection, searchable logs and a repeatable triage process.

## Architecture
See [../01-diagram/architecture.png](../01-diagram/architecture.png). A Splunk Enterprise server (192.168.100.12) on Ubuntu Server receives logs over TCP 9997 from Universal Forwarders on three hosts:

| Host | Role | Logs collected | Index |
|---|---|---|---|
| VRX-DC01 (192.168.100.11) | Domain controller, Windows Server 2025 | Security, System, Sysmon | `wineventlog`, `sysmon` |
| DESKTOP-45T2SF6 (192.168.100.30) | Domain-joined Windows 11 client | Security, System, Sysmon | `wineventlog`, `sysmon` |
| ubuntu-endpoint (192.168.100.20) | Linux host running Suricata IDS | `auth.log`, Suricata `eve.json` | `linux`, `ids` |

Index lag was checked at 0–5 minutes on all Windows hosts. Forwarder configs are in [configs/](configs/).

## What I built
- Splunk Enterprise on a dedicated Linux VM, with separate indexes for Windows, Sysmon, Linux and IDS data, and add-ons for Windows, Sysmon and Suricata parsing
- Universal Forwarders on 3 hosts collecting Windows Security and System logs, Sysmon, `auth.log` and Suricata alerts
- **Six detections** mapped to MITRE ATT&CK, tested against generated activity and then tuned ([searches/detections.md](searches/detections.md)); one runs as a scheduled alert every 15 minutes
- A monitoring dashboard, "Verenox SOC: what needs attention?" ([dashboard/](dashboard/))
- Five detections translated from SPL to KQL for Microsoft Sentinel ([kql/spl-to-kql.md](kql/spl-to-kql.md))
- Three SOPs (brute force, phishing, malware) with a severity and SLA table, plus ticket and shift-handover templates ([sops/](sops/), [templates/](templates/))

## What I found and detected
- **Correlated one brute-force attempt across two hosts:** five failed logons (4625) on the workstation matched five Kerberos pre-authentication failures (4771, code `0x18`) on the domain controller, followed by `0x12`, showing the account lockout policy stopped the guessing before the later successful logon ([VRX-0001](tickets/VRX-0001-brute-force-mpatel.md))
- **Tuned four of six detections after their first run.** A loose wildcard (`*powershell.exe`) matched the Splunk forwarder's own `splunk-powershell.exe`; Windows logon events carry two account names, so filtering the wrong one hid every interactive failure; computer accounts (`$`) and built-in groups caused false positives
- **Wrote 7 tickets** with timelines, evidence queries and FACT/JUDGMENT analysis: 1 escalated, 1 false positive, 3 benign true positives, 1 attack blocked by a control, and 1 phishing analysis ([tickets/](tickets/))
- **Investigated 10 questions** in Splunk's public Boss of the SOC v1 dataset across web, firewall, IDS and Windows logs: traced a website defacement from vulnerability scan to brute-forced admin login, upload and defacement, and a Cerber ransomware infection from a macro document on a USB drive ([investigation/botsv1-findings.md](investigation/botsv1-findings.md))
- **Analyzed a real phishing sample** that passed SPF, DKIM and DMARC and was still phishing: it was sent through a legitimate company's Amazon SES account and used an open redirect on a reputable site ([tickets/phishing-analysis.md](tickets/phishing-analysis.md))

## How it connects
Builds on the Active Directory domain, Group Policy and audit settings in [02-ad-setup/](../02-ad-setup/): the 4625, 4771, 4688 and group-change events these detections rely on exist because of that audit policy, and the account lockout seen in VRX-0001 is the domain's password policy at work.

## Evidence
Screenshots are in [evidence/](evidence/), [dashboard/](dashboard/) and [investigation/](investigation/):
- `evidence/splunk-sources-verified.png`: data from all three hosts in Splunk
- `evidence/saved-searches-list.png`: the six saved detections
- `dashboard/splunk-dashboard.png`: the monitoring dashboard
- `evidence/ticket-000N-*.png` and `evidence/phishing-headers.png`: evidence behind each ticket
- `investigation/botsv1-finding-*.png`: Boss of the SOC findings

## What I would improve
- Encrypt forwarder traffic with TLS and replace Splunk's default certificates and keys
- Run the Linux forwarder under a dedicated least-privilege account instead of root, and manage forwarder configs centrally with a deployment server
- Make the brute-force detection order-aware: confirm the success came after the failures, and exclude successes that follow an account unlock (event 4767)
- Suppress the known false-positive IDS signature for admin hosts, and record service creators directly with event 4697
- Keep detections in version control with automated tests against sample data

## Honest limitations
- Lab data only; all activity on internal hosts was generated deliberately for testing
- KQL translations were written and checked but not executed against a live Sentinel workspace
- Splunk runs on a time-limited trial license; the free license that follows has no alerting
- The hardest part was getting clean data in, not writing searches: a wrong sourcetype name, a forwarder that couldn't read the Sysmon log ("access denied"), and multi-value account fields each looked like a search problem until I traced them back to the data.

## Skills shown
Splunk, SPL, KQL, SIEM administration, Universal Forwarder, Windows event logs, Sysmon, Suricata, MITRE ATT&CK, detection engineering and tuning, alert triage, escalation, SOPs, SLAs, incident ticketing, Boss of the SOC investigation, phishing analysis (headers, SPF, DKIM, DMARC), Python for email analysis
