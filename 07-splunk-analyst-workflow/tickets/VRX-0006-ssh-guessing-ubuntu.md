# Ticket: SSH logon attempts with invalid usernames on ubuntu-endpoint

**ID:** VRX-0006   **Severity:** Low   **Status:** Closed
**Detected (UTC):** 2026-11-13 20:55:12 (first attempt) via search on `index=linux`
**Affected:** host ubuntu-endpoint (192.168.100.20); source 192.168.100.12
**Analyst:** L1 SOC analyst

## Summary
ubuntu-endpoint received 4 SSH connections from 192.168.100.12 over two test sessions, using the non-existent usernames `fakeuser` and `admin`. Every connection was closed before authentication because the server only accepts SSH keys. No session was opened from that source. This was deliberate lab test activity; closed as a true positive blocked by an existing control.

## Timeline (UTC)
| Time | Event | Source log |
| --- | --- | --- |
| 2026-11-13 04:56:30 | `Accepted publickey for ubuntu-user from 192.168.100.1` (baseline: the analyst's own key-based SSH through the VirtualBox NAT gateway) | auth.log on ubuntu-endpoint |
| 2026-11-13 20:55:12 | `Connection closed by 192.168.100.12 port 33150 [preauth]` (no username reached) | auth.log on ubuntu-endpoint |
| 2026-11-13 21:00:02 | `Invalid user fakeuser from 192.168.100.12`, then closed `[preauth]` | auth.log on ubuntu-endpoint |
| 2026-11-13 21:04:23 | `Invalid user admin from 192.168.100.12`, then closed `[preauth]` | auth.log on ubuntu-endpoint |
| 2026-12-03 05:18:57 | `Invalid user fakeuser from 192.168.100.12`, then closed `[preauth]` | auth.log on ubuntu-endpoint |

## Evidence
Screenshot: `evidence/ticket-0006-ssh-attempts.png`.

```spl
index=linux host=ubuntu-endpoint ("Invalid user" OR "preauth" OR "Failed password" OR "Accepted")
| table _time, sourcetype, _raw
| sort _time
```

## Analysis
FACT: 4 connections from 192.168.100.12, using 2 usernames (`fakeuser`, `admin`) that don't exist on the host; every one ended with `[preauth]`.
FACT: no `Failed password` lines exist, because password authentication is disabled (key-only SSH).
FACT: the only `Accepted` logon is `ubuntu-user` by public key from 192.168.100.1, the VirtualBox NAT gateway used by the analyst's own SSH port forward; there are no successes from 192.168.100.12.
FACT: that `Accepted` event appears twice, once as `linux_secure` and once as `auth-too_small`; it was indexed before and after the forwarder's sourcetype was corrected.
JUDGMENT: a username-guessing pattern, stopped by key-only authentication. The source is the lab's Splunk VM, used deliberately for the test.
Verdict: True positive, blocked; no compromise.

## Recommended action
- No action required. Keep password authentication disabled.
- In production: block the source if external, and add `fail2ban` to rate-limit repeated connections.

## Escalation
Not escalated: no successful logon from the source, and the control held.

## Closure notes
Because SSH is key-only, attacks appear as `Invalid user` and `[preauth]` lines, not `Failed password`. A Linux brute-force detection must search for all three patterns or it will miss attacks against hardened hosts. Also: when counting Linux events, deduplicate by `_raw`, since a sourcetype change can index the same line twice.
