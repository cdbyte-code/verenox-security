# BOTS v1 Investigation: Web Defacement and Cerber Ransomware

Investigation of Splunk's public **Boss of the SOC v1** dataset (attack-only subset, ~956k events, fictional company "Wayne Enterprises"). Every answer below came from my own searches; I checked them against the public BOTS v1 question set only after writing my own.

**Method used for every question**

1. State what I'm trying to find in one line.
2. Inventory the data: `index=botsv1 earliest=0 | stats count by sourcetype`.
3. Read one raw event from the chosen sourcetype to learn its field names.
4. Build the search one pipe at a time.
5. Record the answer and what a defender would do with it.

---

## Attack summary

Two separate incidents:

**Incident A: website defacement (`imreallynotbatman.com`, 192.168.250.70)**

```
40.80.148.42  ── Acunetix scan (17,437 requests) ─────────────►  web server
23.22.63.114  ── 412 password guesses on Joomla admin ────────►  web server
40.80.148.42  ── 1 login with the guessed password "batman" ──►  web server
40.80.148.42  ── uploads 3791.exe ────────────────────────────►  web server
23.22.63.114  ── reverse shell (FortiGate alert) ──────────────►  web server
web server    ── fetches defacement image on port 1337 ───────►  23.22.63.114
```

**Incident B: ransomware on a workstation (`we8105desk`, 192.168.250.100), 2016-08-24**

```
16:43:12  explorer.exe ─► WINWORD.EXE          (user opens D:\Miranda_Tate_unveiled.dotm)
16:43:21  WINWORD.EXE  ─► cmd.exe              (macro writes an obfuscated .vbs to %APPDATA%)
16:43:21  cmd.exe      ─► wscript.exe          (runs the script)
16:48:21  wscript.exe  ─► cmd.exe ─► 121214.tmp (Cerber payload in AppData\Roaming)
16:48:41  121214.tmp   ─► cmd.exe ─► taskkill  (payload kills its own process to clean up)
```

---

## Incident A: Web defacement

### Finding 1: Vulnerability scanner IP

**Question:** Which IP was scanning `imreallynotbatman.com` for vulnerabilities?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=stream:http site="imreallynotbatman.com"
| stats count by src_ip
| sort - count
```

**Evidence:** `botsv1-finding-1.png`

| src_ip | count |
|---|---|
| 40.80.148.42 | 17,437 |
| 23.22.63.114 | 1,235 |

**Answer:** `40.80.148.42` sent 17,437 of the site's 19,703 requests, about 14 times more than the next source.

**Why it matters:** no person browses that fast, so this is an automated scanner. Block the IP at the perimeter and assume the attacker now knows the site's weaknesses.

### Finding 2: Scanning tool

**Question:** What tool did the scanner use?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=suricata src_ip=40.80.148.42
| stats count by alert.signature
| sort - count
```

**Evidence:** `botsv1-finding-phase-2.png`. 17,802 Suricata events across 50 distinct signatures. Top rows:

| alert.signature | count |
|---|---|
| ET WEB_SERVER Script tag in URI, Possible Cross Site Scripting Attempt | 103 |
| SURICATA HTTP Host header invalid | 49 |
| ET WEB_SERVER Onmouseover= in URI - Likely Cross Site Scripting Attempt | 48 |
| **ET SCAN Acunetix Version 6 (Free Edition) Scan Detected** | **45** |
| ET WEB_SERVER Possible XXE SYSTEM ENTITY in POST BODY. | 41 |
| ET WEB_SERVER Possible SQL Injection Attempt SELECT FROM | 33 |

**Answer:** **Acunetix** (Version 6, Free Edition), a commercial web vulnerability scanner, named directly by an Emerging Threats signature.

**Why it matters:** the tool explains the spread of other alerts. XSS, SQL injection, XXE and Shellshock probes are Acunetix testing one weakness after another. Defenders should check those weaknesses first, starting with SQL injection.

### Finding 3: Web server IP

**Question:** What is the IP of the server hosting the site?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=stream:http site="imreallynotbatman.com"
| stats count by dest_ip
| sort - count
```

**Evidence:** `botsv1-finding-phase-3.png`

| dest_ip | count |
|---|---|
| 192.168.250.70 | 19,703 |

**Answer:** `192.168.250.70`. It received all 19,703 requests to the site.

**Why it matters:** this identifies the victim system. Every later pivot (uploads, outbound traffic, firewall alerts) filters on this IP.

### Finding 4: Brute-force source

**Question:** Which IP tried to guess the admin password?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*passwd*
| stats count by src_ip, uri
| sort - count
```

**Evidence:** `botsv1-finding-2.png`

| src_ip | uri | count |
|---|---|---|
| 23.22.63.114 | /joomla/administrator/index.php | 412 |
| 40.80.148.42 | /joomla/administrator/index.php | 1 |

**Answer:** `23.22.63.114` made 412 login attempts against the Joomla admin page. The single POST from `40.80.148.42` is the successful login (Finding 5).

**Why it matters:** this is password guessing against an admin panel. Controls that stop it: account lockout, MFA on admin logins, and restricting `/administrator` to internal IPs.

### Finding 5: Password that worked

**Question:** Which password did the attacker use to get in?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*passwd*
| rex field=form_data "passwd=(?<userpassword>[^&]+)"
| stats count, values(src_ip) as source_ips by userpassword
| where count > 1
```

**Evidence:** `botsv1-finding-phase-5.png`

| userpassword | count | source_ips |
|---|---|---|
| batman | 2 | 23.22.63.114, 40.80.148.42 |

**Answer:** `batman`. Of 413 login attempts, it is the only password used twice: once during the brute force from `23.22.63.114`, and once from `40.80.148.42` to log in.

**Why it matters:** the attacker split the work across two IPs, guessing from one and logging in from the other, so blocking only the noisy guesser wouldn't have stopped the login. Correlating by password or account, not just IP, catches this. Next steps: reset the password and treat the admin account as compromised.

### Finding 6: Uploaded executable

**Question:** What executable did the attacker upload to the server?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=suricata dest_ip=192.168.250.70 "*.exe"
| stats count by fileinfo.filename
```

**Evidence:** `botsv1-finding-phase-6.png`

| fileinfo.filename | count |
|---|---|
| /_vti_bin/shtml.exe | 1 |
| 3791.exe | 1 |

Pivot to find who sent it:

```spl
index=botsv1 earliest=0 sourcetype=suricata dest_ip=192.168.250.70 fileinfo.filename="3791.exe"
| table _time, src_ip
```

**Evidence:** `who-uploaded-3791-file.png`

| _time | src_ip |
|---|---|
| 2016-08-10 21:52:47 | 40.80.148.42 |

**Answer:** `3791.exe`, uploaded by `40.80.148.42`, the same IP that logged in with `batman`. The other result, `/_vti_bin/shtml.exe`, is a scanner probe for an old FrontPage file, not an upload.

**Why it matters:** attacker code is now on the server. Get the file's hash, check whether it ran (Sysmon process creation on the server), and plan to rebuild the server rather than clean it.

### Finding 7: Defacement file

**Question:** What file did the web server fetch to deface the site?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=stream:http src_ip=192.168.250.70
| stats count by dest_ip, site, uri
| sort - count
```

**Evidence:** `botsv1-finding-3.png`

| dest_ip | site | uri | count |
|---|---|---|---|
| 108.161.187.134 | update.joomla.org | /core/list.xml | 2 |
| 108.161.187.134 | update.joomla.org | /jed/list.xml | 2 |
| 23.22.63.114 | prankglassinebracket.jumpingcrab.com:1337 | /poisonivy-is-coming-for-you-batman.jpeg | 2 |
| 108.161.187.134 | update.joomla.org | /core/extensions/com_joomlaupdate.xml | 1 |

**Answer:** `poisonivy-is-coming-for-you-batman.jpeg`, fetched from `prankglassinebracket.jumpingcrab.com` on port 1337. That host is `23.22.63.114`, the same IP as the brute force.

**Why it matters:** the server made only 7 outbound web requests in total, so the bad one stands out against a small, explainable baseline (Joomla update checks). Three red flags: the brute-force IP, non-standard port 1337, and a free dynamic-DNS domain. The domain and IP become IOCs to block.

### Finding 8: Firewall's view of the attack

**Question:** What did the FortiGate's threat engine flag against the web server?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=fgt_utm dstip=192.168.250.70
| stats count by attack, srcip
| sort - count
```

**Evidence:** `botsv1-finding-phase-8.png`. 14,293 events across 15 attack types. Key rows:

| attack | srcip | count |
|---|---|---|
| Acunetix.Web.Vulnerability.Scanner | 40.80.148.42 | 4,229 |
| HTTP.URI.SQL.Injection | 40.80.148.42 | 199 |
| Bash.Function.Definitions.Remote.Code.Execution | 40.80.148.42 | 18 |
| **MS.Windows.CMD.Reverse.Shell** | **23.22.63.114** | **1** |

**Answer:** the FortiGate independently identified the Acunetix scanner (4,229 alerts) and its SQL injection and Shellshock probes, all from `40.80.148.42`. The only alert from a different source is a **Windows command reverse shell from `23.22.63.114`**.

**Why it matters:** two independent sensors (Suricata and the FortiGate) agree on the scanner, which raises confidence. The single reverse-shell alert is the most important row in the table despite having the lowest count: it marks the moment the attacker had interactive control of the server. Ranking alerts by count alone would bury it.

---

## Incident B: Cerber ransomware

### Finding 9: Infected workstation

**Question:** Which Windows host was infected by Cerber ransomware?

**Queries:**
```spl
index=botsv1 earliest=0 sourcetype=suricata alert.signature="*Cerber*"
| stats count by src_ip, dest_ip, alert.signature
```
```spl
index=botsv1 earliest=0 192.168.250.100 sourcetype=XmlWinEventLog
| stats count by host
```

**Evidence:** `botsv1-finding-4.png`

| host | count |
|---|---|
| we8105desk | 53,161 |
| we9041srv | 1,660 |
| we1149srv | 1 |

**Answer:** `we8105desk` (192.168.250.100), user Bob Smith's PC. The two servers also log this IP only because Sysmon recorded connections *from* it, which is consistent with ransomware reaching out to file shares.

**Why it matters:** this is patient zero. Isolate it from the network immediately, then check `we9041srv` (the file server) for encrypted files.

### Finding 10: How the infection started

**Question:** What process chain started the infection?

**Query:**
```spl
index=botsv1 earliest=0 sourcetype=XmlWinEventLog host=we8105desk EventCode=1 (ParentImage="*WINWORD.EXE" OR CommandLine="*.dotm*" OR CommandLine="*.vbs*" OR CommandLine="*.tmp*")
| table _time, ParentImage, Image, CommandLine
| sort _time
```

**Evidence:** `botsv1-finding-phase-10_1.png`, `botsv1-finding-phase-10_2.png`, `botsv1-finding-phase-10_3.png`. 24 events. After removing benign noise, the attack chain is:

| Time (2016-08-24) | Parent | Child | What happened |
|---|---|---|---|
| 16:43:12 | explorer.exe | WINWORD.EXE | User opens a Word document |
| 16:43:21 | WINWORD.EXE | cmd.exe | Macro runs a long, obfuscated command that writes `%APPDATA%\%RANDOM%.vbs` |
| 16:43:21 | cmd.exe | wscript.exe | Runs that VBScript from Bob's profile |
| 16:48:21 | wscript.exe | cmd.exe | `cmd /C START "" "C:\Users\bob.smith...\121214.tmp"` |
| 16:48:21 | cmd.exe | 121214.tmp | Cerber payload starts from `AppData\Roaming` |
| 16:48:41 | 121214.tmp | cmd.exe → taskkill | Payload kills its own process (`taskkill /f /im "121214.tmp"`), a common self-cleanup step |

**Benign noise filtered out:**

| Rows | Why they're benign |
|---|---|
| `mms_mini.exe` → `cscript.exe` (08-10 and 08-24 16:06) | Acronis backup software running its own scripts |
| `WmiPrvSE.exe` → `cmd.exe` with `nessus_*.TMP` files (16:33–16:35) | A Nessus credentialed vulnerability scan collecting system info |
| `WINWORD.EXE` → `splwow64.exe` (16:43:27) | Word's normal printing helper |

Pivot to read Word's full command line:

```spl
index=botsv1 earliest=0 sourcetype=XmlWinEventLog host=we8105desk EventCode=1 Image="*WINWORD.EXE"
| table _time, CommandLine
```

**Evidence:** `word-document-name.png`

| _time | CommandLine |
|---|---|
| 2016-08-24 16:43:12 | `"C:\...\Office14\WINWORD.EXE" /n /f "D:\Miranda_Tate_unveiled.dotm"` |

**Answer:** Bob Smith opened `Miranda_Tate_unveiled.dotm`, a macro-enabled Word document, from drive `D:` (removable media). Its macro wrote and ran an obfuscated VBScript, which launched `121214.tmp`, the Cerber ransomware, five minutes later.

**Why it matters:** the infection came through a user-opened document, not a network attack, so the firewall never saw it. Controls: block Office macros in files from untrusted locations, restrict USB storage, and alert on Word spawning `cmd.exe` or `wscript.exe` (MITRE T1204.002, malicious file). The noise rows show why parent-child context matters: `cmd.exe` and `cscript.exe` also run for legitimate reasons, so the parent decides whether it's suspicious.

---

## Lessons

- **Correlate beyond the IP.** One attacker used two addresses; linking them by password and timing revealed the full story.
- **Rare beats frequent.** The reverse-shell alert (count 1) mattered more than 4,229 scanner alerts.
- **Outbound traffic from a server is a strong signal.** Servers rarely start web requests, so the few they make are easy to baseline and check.
- **Parent process decides suspicion.** `cmd.exe` under `WmiPrvSE.exe` was a scanner; `cmd.exe` under `WINWORD.EXE` was the attack.
- **Field names differ by source.** `src_ip` (Stream, Suricata) vs `srcip` (FortiGate). Check one raw event before writing a search.
