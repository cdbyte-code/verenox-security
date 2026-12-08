# Tickets

Investigation tickets written from activity in the Verenox lab. All activity was generated deliberately to test detections; each ticket says so. Times are UTC.

| ID | Title | Severity | Verdict | Status |
|---|---|---|---|---|
| [VRX-0001](VRX-0001-brute-force-mpatel.md) | Password guessing against mpatel, account lockout, then successful logon | High | True positive (lockout worked) | Escalated |
| [VRX-0002](VRX-0002-domain-admins-bcohen.md) | bcohen added to Domain Admins on VRX-DC01 | High | Benign true positive | Closed |
| [VRX-0003](VRX-0003-new-service-labtestsvc.md) | New service LabTestSvc on DESKTOP-45T2SF6 | Medium | Benign true positive | Closed |
| [VRX-0004](VRX-0004-local-admin-splunktest.md) | New local account splunktest added to Administrators | Medium | Benign true positive | Closed |
| [VRX-0005](VRX-0005-ids-splunk-cve-alert.md) | IDS alert for Splunk REST API (CVE-2018-11409) | Low | False positive | Closed |
| [VRX-0006](VRX-0006-ssh-guessing-ubuntu.md) | SSH attempts with invalid usernames on ubuntu-endpoint | Low | True positive, blocked | Closed |
| [VRX-0007](phishing-analysis.md) | Phishing email impersonating FTX via Amazon SES and an open redirect | Medium | Phishing (true positive) | Closed |

**Verdict key**
- **True positive:** malicious or attack-like activity, correctly detected.
- **Benign true positive:** the detection fired on real activity that turned out to be authorised.
- **False positive:** the detection fired on activity that doesn't match what it is meant to find.
