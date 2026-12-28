# DNS and DHCP troubleshooting: Verenox lab

A one-page guide for helpdesk colleagues. It is built from real faults found while moving the Verenox lab network from static addresses to DHCP on the domain controller.

**Golden rule: work from the client outward.** Check the address first, then the DNS server, then the record, then the server's health.

## The environment

| Item | Value |
| --- | --- |
| DNS and DHCP server | `VRX-DC01.verenox.lab`, `192.168.100.11` |
| DHCP scope | `Verenox-LAN`, `192.168.100.30`–`192.168.100.199`, 8-day leases |
| Scope options | Router `192.168.100.1`, DNS `192.168.100.11`, domain `verenox.lab` |
| Exclusion | `192.168.100.50` (Kali, static) |
| Reservation | `192.168.100.30` → `DESKTOP-45T2SF6` (the win-endpoint VM), MAC `08-00-27-B2-2A-88` |
| Zones | `verenox.lab`, `_msdcs.verenox.lab`, reverse zone `100.168.192.in-addr.arpa` (all AD-integrated) |

## Symptom → first commands

| Symptom | First commands | What you learn | Seen in this lab |
| --- | --- | --- | --- |
| "No internet" | `ipconfig /all` | Is there an address? Is it `169.254.x.x`? Which DNS server and gateway? | Used for every case below |
| Address is `169.254.x.x` | `ipconfig /release`, `ipconfig /renew` | Does any DHCP server answer? | Case 2 |
| Wrong address (not the reserved one) | `Get-DhcpServerv4Reservation`, `Get-DhcpServerv4Lease` on the server | Does the reservation's MAC match the client? | Case 1 |
| Name doesn't resolve | `Resolve-DnsName name` | Which server answered, and with what? | — |
| Works by IP, not by name | `Resolve-DnsName name -Server 192.168.100.11` | Is it the DNS server or the record? | — |
| IP doesn't resolve to a name | `Resolve-DnsName <IP> -DnsOnly` | Does a PTR record exist? Check the **Section** column. | Cases 3 and 4 |
| Old answer keeps coming back | `ipconfig /flushdns` (client), `Clear-DnsClientCache` | A stale or negative answer was cached | Case 4 |
| Domain join or logon fails | `nltest /dsgetdc:verenox.lab`, `dcdiag /test:dns` | Can the client find a DC through SRV records? | — |
| Server side | `Get-DnsServerResourceRecord`, `Get-DhcpServerv4Lease`, the DHCP audit log | What the server actually holds and did | Cases 4 and 6 |

## Cases from the lab

### 1. Client got `.31` instead of its reserved `.30`

- **Symptom:** win-endpoint switched to DHCP and received `192.168.100.31` from the pool.
- **Cause:** the reservation had been created with a placeholder MAC (`08-00-27-AA-BB-CC`) instead of the client's real MAC (`08-00-27-B2-2A-88`). The server showed it as `InactiveReservation`.
- **Fix:** on the DC, recreate the reservation with the right MAC, then release and renew on the client:

```powershell
Remove-DhcpServerv4Reservation -IPAddress 192.168.100.30
Add-DhcpServerv4Reservation -ScopeId 192.168.100.0 -IPAddress 192.168.100.30 -ClientId "08-00-27-B2-2A-88" -Name "DESKTOP-45T2SF6"
```

  Then `ipconfig /release` and `ipconfig /renew` on the client gave `.30` (lease state `ActiveReservation`).
- **Gotcha:** `Remove-DhcpServerv4Reservation -ScopeId … -IPAddress …` fails with "Parameter set cannot be resolved". Use `-IPAddress` on its own, or `-ScopeId` with `-ClientId`.
- **Tip:** get the MAC from the client with `Get-NetAdapter | Select-Object Name, MacAddress`. The VM's name in VirtualBox (win-endpoint) is not its hostname (`DESKTOP-45T2SF6`). DHCP and DNS only know the hostname.

### 2. Address is `169.254.x.x` (APIPA)

- **Test:** stopped the DHCP service on the DC (`Stop-Service DHCPServer`), then ran `ipconfig /release` and `ipconfig /renew` on the client.
- **Symptom:** the renew failed ("unable to contact your DHCP server"), and the client gave itself a `169.254.x.x` address (evidence: `dhcp-apipa.png`).
- **Meaning:** a `169.254` address always means "this PC could not reach any DHCP server". It cannot reach the gateway, DNS or the domain. Look at the DHCP server, the network path or the cable, not the PC's settings.
- **Fix:** `Start-Service DHCPServer` on the DC, then `ipconfig /renew` on the client. The client was back on `.30`.

### 3. A reverse lookup "worked" before the reverse zone existed

- **Symptom:** on the DC, `Resolve-DnsName 192.168.100.11` returned `VRX-DC01.verenox.lab` even though there was no reverse zone.
- **Cause:** the **Section** column said `Question`, not `Answer`. The DC recognised its own IP and answered locally; the DNS server was never asked.
- **Fix:** test another host's IP and force DNS only: `Resolve-DnsName 192.168.100.30 -DnsOnly`. That correctly returned "DNS name does not exist" (evidence: `dns-reverse-before.png`). After the zone was created, `.11` returned with Section `Answer`.

### 4. PTR record for the reserved client never registered (open item)

- **Symptom:** after creating `100.168.192.in-addr.arpa`, the zone contained only `11`. `.30` still returned "DNS name does not exist".
- **Tried, no change:** `ipconfig /registerdns` and `/renew` on the client (waited 7 minutes); a fresh lease with `/release` and `/renew`; `Clear-DnsClientCache` on the DC; restarting the DHCP service, then a new lease.
- **Ruled out:**

| Possible cause | Ruled out by |
| --- | --- |
| No reverse zone | Zone exists, AD-integrated |
| Zone refuses dynamic updates | The DC's own `11` PTR registered dynamically |
| DHCP DNS setting off | `Get-DhcpServerv4DnsSetting` shows `DynamicUpdates: Always` at the scope and on the reservation |
| DHCP tried and was rejected | No event 31 or 35 in the DHCP audit log |
| Settings not loaded | Restarted DHCP; still no event 30 |

- **Key finding:** the DHCP audit log (`C:\Windows\System32\dhcp\DhcpSrvLog-<Day>.log`) showed every Assign (10), Renew (11) and Release (12), but **no event 30** (DNS update request). DHCP never attempted the update.
- **Background:** in a Windows domain the client registers its own **A** record, and the **DHCP server** registers the **PTR** record when it grants a lease. The client's A record (`DESKTOP-45T2SF6` → `.30`) was present and correct.
- **Workaround:** a static PTR record:

```powershell
Add-DnsServerResourceRecordPtr -ZoneName "100.168.192.in-addr.arpa" -Name "30" -PtrDomainName "DESKTOP-45T2SF6.verenox.lab"
Clear-DnsClientCache
Resolve-DnsName 192.168.100.30 -DnsOnly
```

  `.30` now resolves with Section `Answer` (evidence: `dns-reverse-after.png`). Static records never age out, so remove this one if the host's IP changes.
- **Next to test:** give DHCP a dedicated DNS update account (`Set-DhcpServerDnsCredential`). That is the recommended setup whenever DHCP runs on a domain controller.

### 5. DNS Client warning 8038, error 10065 (harmless)

- **Symptom:** win-endpoint's System log showed event 8038 ("failed to update and remove host (A or AAAA) resource records") with error code 10065 ("no route to host").
- **Cause:** it was logged at the moment the adapter switched from a static IP to DHCP. Windows tried to remove its old DNS records while it briefly had no address.
- **Action:** none. It is a one-off and unrelated to case 4. Later registrations logged no errors.

### 6. DHCP refused to serve right after installation (working as designed)

- **Symptom:** the DHCP audit log showed `50 Unreachable Domain` and `56 Authorization failure, stopped servicing` at first start, then `55 Authorized (servicing)` three minutes later (evidence: `dhcp-log.png`).
- **Meaning:** a Windows DHCP server in a domain will not hand out leases until it is authorised in Active Directory (`Add-DhcpServerInDC`). This protects the network from rogue DHCP servers. No action was needed once authorisation completed.

## Quick reference

```powershell
# Client
ipconfig /all
ipconfig /release; ipconfig /renew
ipconfig /flushdns; ipconfig /registerdns
Resolve-DnsName <name-or-IP> -DnsOnly
Get-NetAdapter | Select-Object Name, MacAddress

# Server (VRX-DC01)
Get-DhcpServerv4Scope
Get-DhcpServerv4Lease -ScopeId 192.168.100.0
Get-DhcpServerv4Reservation -ScopeId 192.168.100.0
Get-DhcpServerv4DnsSetting -ScopeId 192.168.100.0
Get-Content "C:\Windows\System32\dhcp\DhcpSrvLog-<Day>.log" -Tail 25
Get-DnsServerZone
Get-DnsServerResourceRecord -ZoneName verenox.lab -RRType A
Get-DnsServerResourceRecord -ZoneName "100.168.192.in-addr.arpa"
Clear-DnsClientCache
```

## Evidence

`evidence/dhcp-scope.png`, `evidence/dhcp-client.png`, `evidence/dhcp-lease.png`, `evidence/dhcp-apipa.png`, `evidence/dhcp-log.png`, `evidence/dns-reverse-before.png`, `evidence/dns-reverse-after.png`
