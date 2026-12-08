# Severity and SLA

Every SOP and ticket uses this table to turn "urgent" into numbers. These are example targets for a lab environment; a real employer sets its own.

| Severity | Acknowledge within | Triage complete within | Example |
|---|---|---|---|
| **Critical** | 15 minutes | 1 hour | Confirmed malware on a server |
| **High** | 30 minutes | 4 hours | Brute force followed by a successful logon |
| **Medium** | 4 hours | 1 business day | Suspicious phishing email reported |
| **Low** | 1 business day | 3 business days | Single failed-logon burst, no success |

## Definitions

- **Acknowledge:** an analyst has opened the alert, created a ticket and taken ownership.
- **Triage complete:** the verdict is decided (false positive, handled by SOP, or escalated) and recorded in the ticket.

## Raising or lowering severity

Start from the SOP's default, then adjust:

| Raise one level if | Lower one level if |
|---|---|
| The account is privileged (admin, service account) | The activity is confirmed lab or test traffic |
| The host is a server or domain controller | The source is a known internal device |
| More than one host is involved | The control already blocked it (no success, no execution) |
| Evidence of execution or data access | |

Record the reason for any change in the ticket.

## The three outcomes of triage

| Outcome | What happens | What gets written down |
|---|---|---|
| **False positive** | Close | Why it's harmless, and a tuning idea |
| **Covered by a SOP** | Follow the SOP, then close | Steps taken and evidence |
| **Escalate** | Hand to L2 | Full ticket: timeline, evidence, queries, why L1 can't close it |
