# Verenox Security Lab — Active Directory, Detection, SIEM & Cloud IAM

A self-directed security lab, built in an isolated lab environment. It covers these areas:

- standing up a small Windows Active Directory domain;
- generating and investigating real security telemetry;
- centralising it in a Splunk SIEM for detection and triage;
- analysing malicious network traffic;
- exploiting, then detecting and fixing, an AWS IAM privilege-escalation path;
- securing identity, devices and data in Microsoft 365 with Entra ID, Sentinel, Defender, Intune and Purview.

Fictional company: **Verenox Aerospace Supply**. All users, passwords, and data are synthetic.

## Projects

| Folder | Project |
|---|---|
| [02-ad-setup/](02-ad-setup/) | Active Directory domain, OUs, users, GPOs, and cross-host event correlation |
| [03-scripts/](03-scripts/) | Three PowerShell scripts that export security evidence to CSV |
| [04-pcap/](04-pcap/) | Own-traffic capture and a malicious-PCAP web-attack analysis |
| [05-iam-terraform/](05-iam-terraform/) | AWS IAM privilege escalation: exploit, detection, and fix |
| [06-terraform/](06-terraform/) | Terraform lifecycle with an encrypted, locked remote-state backend |
| [07-splunk-analyst-workflow/](07-splunk-analyst-workflow/) | Splunk SIEM: 6 tuned detections, dashboard, SOPs, 7 tickets, phishing analysis, Boss of the SOC investigation |
| [08-microsoft-security-stack/](08-microsoft-security-stack/) | Entra ID, Conditional Access, PIM, Sentinel, Defender, Intune and Purview; a business email compromise investigation; patching from 5,079 vulnerabilities to 0 |

## Architecture

![Verenox lab architecture](01-diagram/architecture.png)

```text
            verenox.lab domain  (isolated VirtualBox NAT network)
   +------------------------+        +---------------------------+
   |  VRX-DC01 (DC)         |<------>|  win-endpoint (client)    |
   |  Windows Server 2025   |  joins |  Windows 11 LTSC          |
   |  AD DS · DNS · KDC     |        |  domain-joined, GPOs apply|
   |  192.168.100.11        |        |  192.168.100.30           |
   +-----------+------------+        +-------------+-------------+
               |  logs (TCP 9997)                   |
               v                                    v
   +--------------------------------------------------------+
   |  splunk (SIEM)   192.168.100.12                        |
   |  receives Windows, Sysmon, Linux and IDS logs          |
   +--------------------------------------------------------+
               ^
               |  auth.log, Suricata eve.json
   +-----------+------------+
   |  ubuntu-endpoint       |
   |  192.168.100.20        |
   +------------------------+
```

See [01-diagram/](01-diagram/) for the full diagram.

## What I built

### Active Directory & auditing
- Promoted VRX-DC01 to a domain controller for `verenox.lab`; configured DNS and verified health with `dcdiag`.
- Joined win-endpoint to the domain and built an OU structure (Users/dept, Workstations, Admins, ServiceAccounts).
- Created 10 users and groups with PowerShell.
- Authored two GPOs: a password/lockout policy and an Advanced Audit Policy (with command-line process auditing) so events 4624 / 4625 / 4688 / 4672 are logged.
- Generated failed and successful logons and correlated one failed domain logon across two hosts: event 4625 on the client (Logon Type 2) and event 4771 on the DC (Kerberos pre-auth failure, status `0x18`) from the same source IP.
- Moved the domain controller to a new address (`.10` → `.11`) without breaking the domain, then cleaned the stale DNS record.

### PowerShell security scripting
Three scripts ([03-scripts/](03-scripts/)), each exporting CSV evidence:
- `Get-FailedLogons.ps1` — failed logons (event 4625) by user and logon type, reading fields by name via XML.
- `Get-LocalAdmins.ps1` — local Administrators membership, showing Domain Admins nested into the local group.
- `Get-RunningServices.ps1` — running services with their account and executable path; flags services in unusual locations.

### Network traffic analysis
- Captured and read my own DNS / HTTP / TLS traffic ([04-pcap/](04-pcap/)).
- Analyzed a malicious PCAP and determined from packets alone that it was a web server under an automated scan, not an infected host: 622 HTTP requests (615 × 404), a webshell-hunting wordlist, two failed RCE attempts (ThinkCMF, command injection), and refused connections to TCP 8080/8983. Proved the attacks failed by searching for the expected MD5 marker strings. Write-up and MITRE ATT&CK mapping in [04-pcap/web-attack-analysis.md](04-pcap/web-attack-analysis.md).

### AWS IAM security
- Deployed an intentionally vulnerable IAM environment (265 resources) with Terraform into a dedicated throwaway account.
- Exploited the `iam:CreatePolicyVersion` self-escalation path: a role whose only permission was `CreatePolicyVersion` on `Resource: *`, scoped to a policy attached to itself. Rewrote that policy's default version to `*:*` and confirmed administrator access.
- Documented the CloudTrail detection (`CreatePolicyVersion` with `setAsDefault:true` whose new document grants `*`) and the least-privilege fix (scope the resource, apply a permission boundary). See [05-iam-terraform/iam-notes.md](05-iam-terraform/iam-notes.md).
- Practiced the full Terraform lifecycle and an encrypted S3 remote-state backend with locking ([06-terraform/](06-terraform/)).

### SIEM & analyst workflow
Full details in [07-splunk-analyst-workflow/](07-splunk-analyst-workflow/).
- Built Splunk Enterprise on a dedicated Linux VM, fed by Universal Forwarders on 3 hosts: Windows Security and System logs, Sysmon, Linux `auth.log` and Suricata IDS alerts.
- Wrote six MITRE ATT&CK-mapped detections and a monitoring dashboard; tuned four of them after their first run (a wildcard matching Splunk's own process, multi-value account fields, computer accounts).
- Triaged lab activity into 7 tickets with timelines and evidence queries, including a brute force stopped by the account lockout policy above, and a phishing email that passed SPF, DKIM and DMARC and was still phishing.
- Investigated 10 questions in Splunk's public Boss of the SOC v1 dataset, and translated five detections from SPL to KQL.

### Microsoft security stack
Full details in [08-microsoft-security-stack/](08-microsoft-security-stack/).
- **Identity:** mirrored the AD users into Entra ID with Graph PowerShell. Built 3 Conditional Access policies (admin MFA enforced, 2 in report-only mode), a monitored break-glass account, and just-in-time admin with PIM.
- **SIEM:** Microsoft Sentinel with Entra ID and Microsoft 365 connectors, 5 KQL hunting queries, and a break-glass analytics rule. It raised an incident about 7 minutes after the test sign-in, which was then triaged and closed.
- **Devices:** an Entra-joined, Intune-managed Windows 11 device with compliance and BitLocker, onboarded to Defender for Endpoint. Patching took it from 5,079 vulnerabilities (158 Critical) and 35 missing KBs to zero.
- **Business email compromise investigation:**
  - Found a single-factor sign-in from a new device, a hidden inbox rule for "invoice" and "payment" emails, a new MFA device and an OAuth consent grant.
  - Tied the rule to its sign-in session, contained the account in five timed steps, and wrote a customer-facing summary.
- **Data protection:** Purview sensitivity labels, including CUI. A DLP policy for SSNs sent externally showed a policy tip, a user notification and an admin alert.
- **Infrastructure:** DHCP and reverse DNS on the domain controller, plus a joiner/mover/leaver PowerShell script for AD and Entra ID.

## Repo layout
```text
.
├── README.md
├── 01-diagram/                   architecture diagram
├── 02-ad-setup/                  OU/user screenshots, GPO export, event correlation (4625 + 4771)
├── 03-scripts/                   3 PowerShell scripts
│   └── output/                   their CSV output
├── 04-pcap/                      own-traffic capture, malware PCAP write-up + screenshots
├── 05-iam-terraform/             iam-notes.md (privesc path, detection, fix)
├── 06-terraform/                 main.tf, remote-state + plan screenshots
├── 07-splunk-analyst-workflow/   Splunk configs, detections, dashboard, SOPs, tickets, investigations
├── 08-microsoft-security-stack/  Entra ID, Sentinel KQL, Intune/Defender, Purview, BEC tickets, JML scripts
└── evidence/                     supporting screenshots
```

## Skills shown
Active Directory · Group Policy · Windows audit policy & event logs (4624/4625/4688/4672/4771) · PowerShell · Kerberos · Sysmon · Splunk · SPL · KQL · SIEM administration · Universal Forwarder · Suricata · detection engineering & tuning · alert triage · incident ticketing · SOPs & SLAs · phishing analysis (SPF/DKIM/DMARC) · Wireshark / packet analysis · MITRE ATT&CK mapping · AWS IAM · IAM privilege escalation · CloudTrail-based detection · least privilege · Terraform / infrastructure-as-code · Microsoft Entra ID · Conditional Access · PIM · Microsoft Graph PowerShell · Microsoft Sentinel · analytics rules · Microsoft Defender for Endpoint · Defender Vulnerability Management · Defender for Cloud · Intune · BEC investigation · OAuth consent abuse · Exchange Online PowerShell · Microsoft Purview · sensitivity labels · DLP · DHCP · DNS

## Honest limitations
- All work is in an isolated lab; findings and data are synthetic.
- The IAM work was performed in a dedicated throwaway AWS account and fully torn down afterward.
- Splunk runs on a time-limited trial license; activity on internal hosts was generated deliberately for detection testing.
- The Microsoft 365, Entra ID P2 and Sentinel work used trial licenses in a lab tenant. The phishing step of the BEC scenario is described, not performed.
