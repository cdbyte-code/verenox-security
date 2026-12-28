# Defender for Cloud: posture of the Azure subscription

Microsoft Defender for Cloud assesses Azure resources against the **Microsoft cloud security benchmark (MCSB)** and lists **recommendations** to fix. Only the free foundational CSPM features were used. Every paid Defender plan was confirmed **Off**, which keeps the lab within its budget.

## Before

| Measure | Value (17 Dec 2026) |
| --- | --- |
| Secure score | **N/A**: 6 recommendations "Not evaluated" on a new subscription with 1 assessed resource |
| Microsoft cloud security benchmark | **57 of 63** controls passed |

Evidence: `evidence/secure-score-before.png`, `evidence/mcsb-before.png`

## What I fixed

| Recommendation | What I changed | Why it matters |
| --- | --- | --- |
| Subscriptions should have a contact email address for security issues | Environment settings → subscription → **Email notifications**: added a security contact email | Microsoft and Defender need someone to tell when they detect an attack on the subscription |
| Email notification for high severity alerts should be enabled | Same page: turned on notifications for **high-severity alerts** | A critical alert that nobody receives is the same as no alert |
| Email notification to subscription owner for high severity alerts should be enabled | Same page: notify the **Owner** role | The owner can act even if the named contact is unavailable |
| There should be more than one owner assigned to your subscription | Subscription → Access control (IAM): added `breakglass01` as a second **Owner** (active, permanent) | A single owner is a single point of failure. If that account is locked out or compromised, nobody can recover the subscription. |
| MFA should be enabled for accounts with owner permissions | Already met for the admin owner through **CA001** (MFA for Global Administrators) | The break-glass owner is deliberately excluded from Conditional Access. It has MFA registered and is protected by monitoring instead. |

## After

| Measure | Value (19 Dec 2026) |
| --- | --- |
| Secure score | Still **not calculated** (single-resource subscription, free tier) |
| Microsoft cloud security benchmark | **58 of 63** controls passed (**+1**) |

Evidence: `evidence/mcsb-after.png`, `evidence/dfc-email-notifications.png`, `evidence/dfc-second-owner.png`

## Notes

- **Assessments are slow.** The secure score and benchmark refresh over hours, not minutes. The "after" result appeared about two days after the fixes, and the Security posture page still showed no secure score. On a fuller subscription with VMs, storage and networks, the score is the main measure. Here the benchmark is the honest one.
- **Security alerts: 0.** The subscription holds only the Log Analytics workspace used by Sentinel, so there is little to attack or misconfigure.
- **Next steps for a real subscription:**
  - turn on Defender CSPM for attack-path analysis;
  - assign the MCSB initiative to the management group, so every new subscription inherits it;
  - review the remaining 5 failed controls.
