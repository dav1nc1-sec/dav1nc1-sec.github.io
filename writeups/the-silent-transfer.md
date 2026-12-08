---
difficulty: Easy
date: 2026-12-08
summary: Reconstruct a quiet breach from Zeek/Snort/PCAP — a typosquat dropper, TLS C2, a 23-host SMB sweep, an RDP pivot, and ~312 MB of finance data exfiltrated.
tags: [forensics, dfir, zeek, pcap, c2, ja4, lateral-movement, exfiltration]
---

# The Silent Transfer

A blue-team / network-forensics room rather than a boot2root. You're an analyst at THM Security Services; the client, Helios Software Group, escalated suspicious encrypted outbound traffic from a developer workstation at 22:41 on 14 November, with a Snort alert hinting at command-and-control and firewall logs showing follow-on connections that don't match normal dev activity. The brief is explicit: *work from the evidence, not the alert name*, and separate confirmed network behaviour from assumptions about intent. The objective is to confirm whether the alert is real C2, scope the external infrastructure, work out what happened before and after the first beacon, check for lateral movement, and confirm whether data left — and estimate the exposure.

## The evidence bundle

Everything lives in `/home/ubuntu/capstone/`:

| File | What it is |
|------|------------|
| `snort_alerts.log` | Snort detection output |
| `zeek_logs/` | Zeek `conn`, `dns`, `ssl/tls`, `http`, `files`, `notice` logs |
| `investigation.pcap` | Packet capture — **only part** of the outbound archive transfer |
| `fortigate_traffic.log` | FortiGate firewall, internal + cross-subnet traffic |
| `references/` | Local threat-intel + MITRE ATT&CK material |

Two notes from the brief that shape the whole investigation: file-hash answers come from the **`sha256`** field in Zeek's **file records** (not from hashing anything yourself), the client fingerprint is the **`ja4`** field in the TLS records, and because the PCAP captured only part of the final transfer, the complete archive hash has to come from the Zeek file record rather than the packets.

Zeek logs are tab-separated with a `#fields` header, so `zeek-cut` is the right tool throughout (and `awk` against the header where it isn't installed).

## Confirming the C2 (is the alert real?)

Start at the detection. The Snort activity clusters around **03:47 UTC**; correlating that window with the repeated encrypted outbound sessions in the FortiGate log points at one internal origin:

```
10.14.30.88  ->  194.165.16.56:443
```

So the compromised workstation is **`10.14.30.88`** and the external C2 server is **`194.165.16.56`** on 443. The traffic is repeated, regular, TLS to a single external host — the shape of beaconing, not browsing. The TLS record confirms it's a consistent client:

```bash
cat zeek_logs/ssl.log | zeek-cut id.orig_h id.resp_h server_name ja4 version | grep 194.165.16.56
```

The client **JA4** fingerprint is `t13d190900_9dc949149365_97f8aa674fd9` (the `t13d` prefix = a TLS 1.3 client), identical across every session — a single tool beaconing out. The workstation's **first** connection to the C2 left from source port **`51000`**:

```bash
cat zeek_logs/conn.log | zeek-cut ts id.orig_h id.orig_p id.resp_h id.resp_p \
  | awk '$4=="194.165.16.56"' | sort -n | head -1
```

A beaconing cadence to a single external IP, one stable client fingerprint, firing a C2 Snort rule — this is real command-and-control, not stray developer traffic.

## Working backwards: the delivery

Before the first beacon, something had to land on the host. Walking the workstation's DNS/HTTP activity backwards from the C2 start finds the fetch that preceded it — the dropper was delivered from:

```
cdn-updates.microsoftservice.net
```

It reads like a Microsoft update CDN, which is the point — `microsoftservice.net` is **not** a Microsoft domain. That's the lure. The file it served is recorded in Zeek's file log; the record for the download *to* the victim carries its hash:

```bash
cat zeek_logs/files.log | zeek-cut ts tx_hosts rx_hosts source mime_type filename sha256 | grep 10.14.30.88
```

Dropper SHA-256:

```
7f3b2e1a9c8d4f5e6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90
```

So the order of events is: workstation pulls a "CDN update" from the typosquat → that binary beacons out to `194.165.16.56:443`.

## What the attacker did on the C2 channel

Although the C2 rides on 443, the application-layer content is recoverable in the PCAP — the issued command is base64-encoded in the payload rather than protected by the TLS session. Following the C2 stream:

```bash
tshark -r investigation.pcap -q -z conv,tcp | grep 194.165.16.56     # find the stream index
tshark -r investigation.pcap -Y "ip.addr==194.165.16.56" -z follow,tcp,ascii,<stream#>
```

Decoding the base64 blob gives the first command the operator ran:

```
whoami
```

A classic post-exploitation first move — confirm what account context the implant is running as before going further.

## Discovery → lateral movement

With C2 established, the workstation starts touching other internal hosts on SMB (445). Counting the unique internal destinations of that sweep:

```bash
cat zeek_logs/conn.log | zeek-cut id.orig_h id.resp_h id.resp_p \
  | awk '$1=="10.14.30.88" && $3==445 {print $2}' | sort -u | wc -l
```

**23** unique internal hosts — a share-discovery sweep looking for somewhere worth going. (Worth eyeballing the list to confirm every hit is RFC1918 internal before trusting the count.)

The sweep pays off with an **RDP** pivot. Filtering for 3389 out of the workstation:

```bash
cat zeek_logs/conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p service \
  | awk '$4==3389'
```

The attacker opens an RDP session to the internal server **`10.14.0.12`**. Activity has now left patient zero — this is confirmed lateral movement, workstation → internal server.

## Exfiltration and exposure

The interesting telemetry now originates from the pivot server, not the workstation. Looking at DNS *from* `10.14.0.12`, the lookup immediately before a large outbound flow is:

```bash
cat zeek_logs/dns.log | zeek-cut ts id.orig_h query answers | awk '$2=="10.14.0.12"'
```

```
backup.corpfiles-sync.com
```

Another plausible-sounding disguise — a "corporate file-sync / backup" domain for data walking out the door. The transfer itself is in the file log; since the PCAP is only partial, the file record is where the complete picture is:

```bash
cat zeek_logs/files.log | zeek-cut ts tx_hosts rx_hosts source mime_type total_bytes filename sha256 \
  | grep 10.14.0.12
```

```
10.14.0.12 -> 185.213.154.201   application/zip
Q4-Finance-Backup-2025.zip   312,447,821 bytes   (~312 MB)
sha256: a3f8e2c1d4b7a9e0f2c3d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6
```

So ~**312 MB** left the network — a ZIP named `Q4-Finance-Backup-2025.zip`, sent from the internal server `10.14.0.12` to the external endpoint `185.213.154.201` (the IP `backup.corpfiles-sync.com` resolves to). The filename alone makes the exposure clear: **this is a confirmed loss of Q4 finance data**, not a near-miss.

## The full path, in one line

Typosquat "CDN update" (`cdn-updates.microsoftservice.net`) drops a binary on workstation `10.14.30.88` → TLS beacon to C2 `194.165.16.56:443` (JA4 `t13d190900_9dc949149365_97f8aa674fd9`, first src port `51000`, operator runs `whoami`) → SMB discovery across 23 internal hosts → RDP pivot to `10.14.0.12` → that server resolves `backup.corpfiles-sync.com` and ships `Q4-Finance-Backup-2025.zip` (~312 MB) to `185.213.154.201`.

## Mapped to ATT&CK

- **Initial Access / Ingress Tool Transfer** — dropper from the Microsoft-CDN typosquat (T1566 / T1105)
- **Command and Control** — TLS beaconing, web-protocol C2, encrypted channel (T1071.001 / T1573); **Account Discovery** `whoami` (T1033)
- **Discovery** — SMB/network share sweep of 23 hosts (T1046 / T1135)
- **Lateral Movement** — RDP (T1021.001)
- **Collection / Exfiltration** — archive the data (T1560), exfil over a web service to an external host (T1567)

## Indicators of compromise

| Type | Value |
|------|-------|
| Workstation (patient zero) | `10.14.30.88` |
| Pivot / exfil source | `10.14.0.12` |
| C2 server | `194.165.16.56:443` |
| Exfil endpoint | `185.213.154.201` |
| Delivery domain | `cdn-updates.microsoftservice.net` |
| Exfil domain | `backup.corpfiles-sync.com` |
| C2 client JA4 | `t13d190900_9dc949149365_97f8aa674fd9` |
| Dropper SHA-256 | `7f3b2e1a9c8d4f5e6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90` |
| Archive SHA-256 | `a3f8e2c1d4b7a9e0f2c3d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6` |

## Remediation

- **Block and alert on look-alike domains.** `cdn-updates.microsoftservice.net` and `backup.corpfiles-sync.com` both impersonate trusted services; DNS filtering plus newly-registered-domain detection would have caught the delivery and the exfil before data moved.
- **Egress control.** A developer workstation beaconing to an unknown IP on 443, and an internal server uploading 312 MB to the internet, are both policy violations — restrict outbound by host/role and alert on large outbound volumes.
- **Fingerprint-based C2 detection.** The stable JA4 across every beacon is exactly what fingerprint alerting (JA4 / JA3) is for; pair it with beacon-interval analytics.
- **Segment and restrict SMB/RDP.** A workstation sweeping 445 across 23 hosts and then RDP-ing to a server should trip network segmentation and lateral-movement detection; limit which hosts may speak SMB/RDP to servers.
- **Protect the crown-jewel data.** The finance archive should sit behind DLP and access controls that make a bulk ZIP export to an external endpoint impossible, or at least loud.
