# SOP: Suspected phishing email

## Purpose
Handle a suspicious email reported by a user or flagged by a mail filter, and decide whether anyone was compromised.

## Trigger
- A user reports an email ("Report phishing" button, or forwards it to the security mailbox).
- A mail gateway or IDS alert flags a message, link or attachment.

## Severity and SLA
| Situation | Severity |
|---|---|
| Reported, nobody clicked or opened the attachment | **Medium** |
| Someone clicked a link or opened an attachment | **High** |
| Credentials entered on a fake page, or attachment executed | **Critical** if the account is privileged, otherwise **High** |

See [severity-and-sla.md](severity-and-sla.md) for response times.

## Triage steps

**Safety first:** work only inside an isolated analysis VM with no shared folders or clipboard. Open the `.eml` as text. Never double-click it in a mail program, and never visit its links.

1. **Get the original message** as a `.eml` file (with full headers), not a forward or screenshot.

2. **Read the headers first:**
   ```bash
   grep -iE '^(From|Reply-To|Return-Path|Received|Authentication-Results|Message-ID|Subject|Date):' sample.eml
   ```
   Check:
   - `From`: is the domain a lookalike (`verenox-support.com`, `veren0x.com`)?
   - `Reply-To`: does it differ from `From`?
   - `Return-Path`: does its domain match `From`?
   - `Received`: read from the **bottom** up; the lowest line is the true origin.
   - `Authentication-Results`: did `spf`, `dkim` and `dmarc` say `pass`, and for which domains? Look up the records yourself: SPF on the `smtp.mailfrom` domain, DMARC at `_dmarc.` + the **From** domain, DKIM at `<s=>._domainkey.<d=>` from the `DKIM-Signature` header.

   **A pass is not a verdict.** SPF, DKIM and DMARC prove which domain sent the message, not that the domain is who the display name claims. A phishing email sent from the attacker's own domain, or through a legitimate company's compromised mail account, can pass all three. Compare the display name with the sending domain.

3. **Extract links without clicking them.** A quick first look:
   ```bash
   grep -oiE 'https?://[^"<> ]+' sample.eml | sort -u
   ```
   Bodies are often base64 or quoted-printable encoded, which hides links from `grep`; decode the text parts with Python's `email` module (`get_payload(decode=True)`) and pair each link's real destination (`href`) with the text the reader sees. Check for:
   - text that names one site while the link goes to another
   - **open redirects**: a reputable domain whose parameter (`returnurl=`, `url=`, `redirect=`) forwards to the real phishing page
   - free hosting or URL shorteners

   Defang **every** occurrence before writing it down, including URLs inside another URL's parameters: `hxxp://evil[.]example[.]com`. Never Ctrl+click a link in a terminal.

4. **Check attachments by hash, not by opening them:**
   ```bash
   sha256sum attachment.bin
   ```
   Look the hash up on VirusTotal. Do not upload the file itself; that can alert the attacker and expose company data.

5. **Find out who else got it:** same subject, sender or link in the mail logs. Every recipient is part of the ticket.

6. **Answer the key question — did anyone click or open it?** Search for the domain in DNS and network logs:
   ```spl
   index=ids sourcetype=suricata event_type=dns "<domain>"
   | stats count by src_ip, dns.rrname
   ```
   And on Windows hosts (Sysmon network connections and process creation):
   ```spl
   index=sysmon ("<domain>" OR "<attachment name>")
   | stats count by host, EventCode
   ```

## Decision criteria

| Verdict | When |
|---|---|
| **False positive** | A sender the recipient really deals with, the display name matches the sending domain, links go where they say, and the content is expected (a real vendor, real marketing). Authentication passing alone is not enough. |
| **True positive, no compromise** | Phishing confirmed, but no DNS lookups, connections or attachment execution from any recipient |
| **Escalate** | Anyone visited the link, entered credentials, or opened the attachment |

The key decision is the click. No click means "report, block and delete". A click means "investigate a possibly compromised account".

## Escalation
Escalate to L2 with: the headers, defanged indicators (sender, domains, URLs, hashes), the list of recipients, and evidence of who clicked. Recommend:
- block the sender domain and URLs at the mail gateway and proxy; for an open redirect, block the redirect pattern rather than the whole legitimate domain
- if a legitimate company's mail account sent it, report the abuse to that company and to its mail provider (for example, Amazon SES)
- remove the message from all mailboxes
- for anyone who entered credentials: reset password, revoke sessions, check for new mailbox rules and MFA changes

## Closure
Record the verdict, defanged IOCs, recipients, and whether each one clicked. Never commit raw `.eml` files with live links to a repository; commit the analysis only.
