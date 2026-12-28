# Conditional Access

Conditional Access is Entra ID's policy engine. Every sign-in is checked as **if** (who, to what, from where, with which client) **then** (grant, require MFA, or block). This tenant replaced **security defaults** with three named policies, so each control is explicit, testable and has its own exceptions.

## Foundations

| Item | Setting | Why |
| --- | --- | --- |
| Security defaults | **Disabled** | Conditional Access policies can't be saved while security defaults are on. Once they're off, these policies are the only MFA enforcement. |
| Named location | `Allowed countries`: United States | Used by CA003 as the trusted geography |
| Exclusion group | `CA-Exclude-BreakGlass`, containing `breakglass01` | Every policy excludes the **group**, not the user. A second break-glass account is then added once, without editing every policy. |
| Break-glass account | `breakglass01`: permanent Global Administrator, MFA registered, excluded from all policies | It keeps admin access if a policy or MFA outage locks everyone else out. It is **monitored by a Sentinel analytics rule** (see [VRX-0101](tickets/VRX-0101-breakglass-signin.md)). |

## The three policies

| Setting | CA001-RequireMFA-Admins | CA002-Block-LegacyAuth | CA003-Block-UnexpectedCountries |
| --- | --- | --- | --- |
| **Users: include** | Directory roles: Global Administrator, Security Administrator, User Administrator, Privileged Role Administrator, Conditional Access Administrator | All users | All users |
| **Users: exclude** | `CA-Exclude-BreakGlass` | `CA-Exclude-BreakGlass` | `CA-Exclude-BreakGlass` |
| **Target resources** | All resources | All resources | All resources |
| **Conditions** | none | Client apps: Exchange ActiveSync and Other clients only | Locations: include Any, exclude `Allowed countries` |
| **Grant** | Require MFA | Block access | Block access |
| **State** | **On** | Report-only | Report-only |

### Why each one

- **CA001: MFA for admins.** Admin accounts are the most valuable to steal. Targeting **roles** rather than named users means a new admin is covered the moment the role is assigned, including through PIM activation.
- **CA002: block legacy authentication.** Old protocols (POP, IMAP, SMTP AUTH, ActiveSync basic auth) can't do MFA, so password-spray attacks use them to bypass it. Blocking them closes that side door.
- **CA003: block unexpected countries.** It includes every location and excludes the allowed ones, so only unexpected countries match. This is the standard pattern for location blocks.

## Testing before enforcing

Each policy was tested with the **What If** tool before anything was switched on:

| Test | Input | Expected and observed |
| --- | --- | --- |
| 1 | `mpatel`, client app Exchange ActiveSync | CA002 **would block** |
| 2 | `lvogel` (an admin), browser, United States | CA001 **requires MFA** |
| 3 | `lvogel`, browser, Brazil | CA003 **would block** |

Then I made real sign-ins in private windows and checked each sign-in's **Report-only** tab in the sign-in logs, which shows what each report-only policy *would* have done. CA001 was switched **On** only after confirming the admin account had MFA registered (checked with `Get-MgUserAuthenticationMethod`).

Report-only mode is the safe way to roll out a block policy. It shows who would be affected (service accounts, old clients, travelling staff) before anyone is locked out.

## Problems I hit

| Problem | Cause | Fix |
| --- | --- | --- |
| The portal warned that enabling CA001 could lock me out | The policy targets Global Administrator, the role I was signed in with | Registered MFA for the admin first, confirmed it with Graph PowerShell, and kept the break-glass account excluded and ready |
| The admin's Authentication methods page looked empty, though MFA was registered | A portal display issue | Checked with `Get-MgUserAuthenticationMethod`, which listed Microsoft Authenticator |
| No MFA prompt when testing a user who already had MFA | The browser reused an earlier session. The sign-in log showed MFA "previously satisfied" and "satisfied by claim in the token". | Closed all private windows and tested in a fresh session. Lesson: a missing prompt doesn't always mean a missing policy. Read the sign-in log's authentication details. |

## What this design missed

The [business email compromise investigation](tickets/VRX-0102-bec-mpatel.md) found that `mpatel` signed in from a new device with **single-factor authentication**, because CA001 covers admins only. CA003 would not have helped either, because the sign-in came from a US mobile network.

**Recommended next policies:**

1. **CA004: require MFA for all users** (excluding break-glass), preferably phishing-resistant methods (passkeys, Windows Hello for Business).
2. **Move CA002 and CA003 from report-only to On** after reviewing their report-only results.
3. **Require a compliant device** for admin portals, now that Intune compliance is in place.
4. **Token protection** for supported apps, which binds sign-in tokens to the device and blunts adversary-in-the-middle session theft.

## Evidence

- `evidence/ca-policies.png`: the three policies and their states
- `evidence/ca-whatif-1a.png` to `ca-whatif-3b.png`: the What If inputs and results
- `evidence/ca-report-only.png`, `ca-report-only-a.png`, `ca-report-only-b.png`: the Report-only tab of real sign-ins
- `evidence/admin-mfa-methods.png`: the admin's MFA registration, confirmed with Graph PowerShell
