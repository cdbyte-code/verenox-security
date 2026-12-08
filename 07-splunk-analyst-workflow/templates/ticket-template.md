# Ticket: (short plain title, e.g. "Possible password guessing against mpatel")

**ID:** VRX-0000   **Severity:** (Critical / High / Medium / Low, from severity-and-sla.md)   **Status:** Open / Escalated / Closed
**Detected (UTC):** (YYYY-MM-DD HH:MM) via (alert or saved search name)
**Affected:** (accounts, hosts, IPs)
**Analyst:** (your name)

## Summary
(2 to 3 sentences a busy reader can stop after: what happened and your conclusion.)

## Timeline (UTC)
| Time | Event | Source log |
| --- | --- | --- |
| | | |

## Evidence
(The exact SPL or KQL you ran, in a code block, and the key result. Screenshot name if any.)

```spl
(query)
```

## Analysis
FACT: (what the logs prove, with numbers)
JUDGMENT: (what you infer from the facts, labeled as judgment)
Verdict: True positive / False positive / Benign true positive

## Recommended action
(Containment or next step.)

## Escalation
(To whom, and why L1 can't close it. Write "Not escalated" and why, if closed at L1.)

## Closure notes
(Verdict reason, and any tuning idea.)

---

**Writing rules**
- Use UTC and say so.
- Separate facts from judgment; label judgment.
- Include every query so anyone can rerun it.
- Defang external indicators: `hxxp://example[.]com`, `23.22.63[.]114`. Internal lab IPs can stay as they are.
