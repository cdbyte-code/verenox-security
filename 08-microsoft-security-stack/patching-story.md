# Patching story: win-cloud01 (desktop-7fg9r9h)

**Device:** win-cloud01, Windows 11 IoT Enterprise LTSC 24H2, Entra-joined, Intune-managed, onboarded to Microsoft Defender for Endpoint
**Tool:** Defender Vulnerability Management (device page → Security recommendations, Discovered vulnerabilities, Missing KBs)
**Evidence:** `evidence/vuln-before-a/b/c.png`, `evidence/vuln-after-a/b/c.png`, and CSV exports in `evidence/`

## The problem

The VM was installed from a late-2024 Windows 11 ISO and had never been updated. Defender's first full assessment showed it was about two years of security updates behind.

## Before and after

| Measure | Before (18 Dec 2026, 22:25 UTC) | After (19 Dec 2026, 05:38 UTC) |
| --- | --- | --- |
| Discovered vulnerabilities (CVEs) | **5,079** | **0** |
| of which Critical / High | 158 / 3,568 | 0 / 0 |
| with a public exploit / known active threats | 56 / 41 | 0 / 0 |
| Missing KBs | **35** (Oct 2024 KB5044284 to Dec 2026 KB5143579) | **0** |
| Security recommendations | **59** (2 software updates + 57 configuration) | **60** (0 software updates + 60 configuration) |
| Windows 11 weaknesses | 4,866 | 0 |
| Edge weaknesses | 213 | 0 |
| OS build (`winver`) | 26100.1742 | 26100.10251 |

## What fixed it

- **Windows Update** on the VM, run repeatedly until it reported "You're up to date". The cumulative updates replace each other, so the latest one closes most of the 35 missing KBs at once.
- **Edge update** from `edge://settings/help`.
- Defender rescanned the device a few hours later, and the CVE and KB counts dropped to zero.

## What patching did not fix, and why

Both **software update** recommendations disappeared, but **every configuration recommendation stayed**. Patches change code, not settings. The remaining 60 items need **policy**, for example:

| Area | Examples | How to fix in this environment |
| --- | --- | --- |
| Attack surface reduction | Block Office child processes, block obfuscated scripts, block PsExec/WMI process creation | Intune → Endpoint security → Attack surface reduction (start in Audit mode) |
| Credential protection | Credential Guard, VBS, Memory Integrity (HVCI), LAPS | Intune → Endpoint security → Account protection; Windows LAPS policy |
| Network | Disable NTLM, LDAP signing, SMB signing, LAN Manager level | Intune settings catalog / security baseline |
| Antivirus | PUA protection in block mode, Network Protection, email scanning | Intune → Endpoint security → Antivirus |

**Three new recommendations appeared after the update:** minimum password length 14, password history 24 and minimum password age 1 day. They are local account password policies that Defender assessed after the rescan. They are also configuration items, fixed with an Intune account policy or the Windows security baseline.

## Takeaway

Patching took the device from 5,079 known vulnerabilities, 56 of them with public exploits, to zero. It did not change its configuration posture. Vulnerability management covers two jobs:

- **keep software current**, which can be automated with Windows Update for Business rings in Intune;
- **harden the configuration**, which needs policy, rolled out in audit mode first.

**Next step:** apply the Microsoft security baseline for Windows through Intune and re-measure the configuration recommendations.
