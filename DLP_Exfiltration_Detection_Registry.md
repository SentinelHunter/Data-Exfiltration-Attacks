# Data Exfiltration & DLP-Bypass Detection Registry

> A defensive DFIR / detection-engineering reference covering 30 data-exfiltration and DLP-bypass techniques, each analyzed for **detection (Splunk + Microsoft Purview)**, **incident response**, and **forensics**.

![Scope](https://img.shields.io/badge/scope-blue--team%20%7C%20DFIR%20%7C%20detection--engineering-blue)
![MITRE](https://img.shields.io/badge/mapped--to-MITRE%20ATT%26CK-red)
![Status](https://img.shields.io/badge/status-living--document-green)

---

## ⚠️ Intended Use & Scope

This registry is written for **defenders**: SOC analysts, detection engineers, threat hunters, DFIR responders, and cloud-security architects. Mechanism descriptions are intentionally kept at the **conceptual level required to detect, contain, and investigate** each technique. It does **not** contain operational offensive tooling, working exfiltration payloads, or step-by-step tradecraft for evading a specific named control.

Every entry maps to public knowledge already documented in **MITRE ATT&CK**, vendor security documentation, and standard SANS/GIAC DFIR curricula.

Use only against systems you are authorized to defend, monitor, or test.

---

## How to Read Each Entry

Each of the 30 techniques uses the same 8-point framework:

| # | Section | Purpose |
|---|---------|---------|
| 1 | **Mechanism & Basics** | Technical definition and baseline behavior |
| 2 | **What is Abused** | The protocol / feature / API / config being exploited |
| 3 | **Why it is Abused** | Attacker motivation (evasion, blending, logging gaps) |
| 4 | **Splunk Detection** | Index / sourcetype / fields + conceptual SPL outline |
| 5 | **Microsoft Purview Detection** | Exact audit activity / event / alert to hunt |
| 6 | **What to Check in the Logs** | Anomalies, artifacts, strings, spikes |
| 7 | **Incident Response** | Containment, eradication, blast-radius |
| 8 | **Forensics** | Disk / memory / control-plane / network artifacts to preserve |

> **Log-source precision note:** Throughout this document, **Splunk** sections assume you are ingesting raw telemetry (Sysmon, Zeek/Suricata, firewall, proxy, EDR, cloud provider logs such as CloudTrail/Azure Activity/GCP Audit). **Purview** sections assume Microsoft 365 / Entra ID governance telemetry (Unified Audit Log, Insider Risk Management, Endpoint DLP, Information Protection, Defender). The two are complementary, not interchangeable: Splunk sees the *network/host wire*, Purview sees the *M365 control plane and labeled-content activity*.

---

## Table of Contents

**Category A — Network & Protocol-Based Exfiltration**
1. [DNS Tunneling](#1-dns-tunneling)
2. [ICMP Tunneling](#2-icmp-tunneling)
3. [HTTP/S Header & Cookie Injection](#3-https-header--cookie-injection)
4. [NTP Covert Channels](#4-ntp-covert-channels)
5. [SSH Tunneling & Reverse SOCKS Proxies](#5-ssh-tunneling--reverse-socks-proxies)
6. [FTP/SFTP/SCP via Native OS Binaries (LotL)](#6-ftpsftpscp-via-native-os-binaries-lotl)
7. [Protocol Switching / WebSockets](#7-protocol-switching--websockets)

**Category B — Cloud Control Plane & Storage Abuse**
8. [Object Storage Misconfiguration](#8-object-storage-misconfiguration)
9. [Signed URLs / SAS Token Abuse](#9-signed-urls--sas-token-abuse)
10. [Malicious Cloud Data Replication](#10-malicious-cloud-data-replication)
11. [Backup / Snapshot Sharing](#11-backup--snapshot-sharing)
12. [App Registration / OAuth Token Abuse](#12-app-registration--oauth-token-abuse)
13. [IaC Secrets Leakage](#13-iac-secrets-leakage)
14. [Cloud Database Snapshot Export](#14-cloud-database-snapshot-export)

**Category C — Endpoint & Application-Level DLP Bypass**
15. [Steganography](#15-steganography)
16. [Archive Weaponization](#16-archive-weaponization)
17. [Alternate Data Streams (ADS)](#17-alternate-data-streams-ads)
18. [Clipboard Hijacking & Text Smuggling](#18-clipboard-hijacking--text-smuggling)
19. [Encrypted Webmail / Personal Cloud Uploads](#19-encrypted-webmail--personal-cloud-uploads)
20. [VDI Pixel Sniffing / OCR Bypass](#20-vdi-pixel-sniffing--ocr-bypass)
21. [Native Document Obfuscation](#21-native-document-obfuscation)

**Category D — Email & Collaboration Platform Leaks**
22. [Transport / Forwarding Rules](#22-transport--forwarding-rules)
23. [Malicious SharePoint/Teams External Sharing](#23-malicious-sharepointteams-external-sharing)
24. [eDiscovery / Content Search Abuse](#24-ediscovery--content-search-abuse)
25. [Personal Device Syncing](#25-personal-device-syncing)
26. [Teams/Slack Webhook Exploitation](#26-teamsslack-webhook-exploitation)

**Category E — Advanced & Living off the Land**
27. [Git Repository Exfiltration](#27-git-repository-exfiltration)
28. [DNS Query-String Data Staging](#28-dns-query-string-data-staging)
29. [Living off the Cloud (rclone/AzCopy)](#29-living-off-the-cloud-rcloneazcopy)
30. [Supply Chain / CI-CD Pipeline Exfiltration](#30-supply-chain--ci-cd-pipeline-exfiltration)

- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [General Hunting Baselines](#general-hunting-baselines)
- [Contributing](#contributing)

---

## Category A — Network & Protocol-Based Exfiltration

### 1. DNS Tunneling

**1. Mechanism & Basics**
DNS is a near-universally permitted egress protocol. Tunneling encodes application data inside DNS query and response fields, using an attacker-controlled authoritative name server as the receiving endpoint. Data rides out in the labels of queries; command/response rides back in answer records. Because most environments never inspect DNS payloads, it becomes a low-and-slow covert channel. (MITRE T1071.004 / T1048.003)

**2. What is Abused**
The recursive resolution path itself, plus record types that carry arbitrary text: `TXT`, `NULL`, `CNAME`, and encoded `A`/`AAAA` responses. The attacker owns the authoritative NS for a delegated domain, so every subdomain lookup is delivered to them regardless of internal filtering.

**3. Why it is Abused**
DNS is almost never blocked, rarely payload-inspected, blends with legitimate resolver noise, and traverses egress firewalls and web proxies transparently. Default DNS logging is frequently disabled or under-retained.

**4. Splunk Detection (Query & Logs)**
Sources: Sysmon EventID 22 (DnsQuery), Zeek `dns.log`, or `sourcetype=stream:dns` / firewall DNS logs.
Conceptual SPL outline:
```
index=dns OR sourcetype=stream:dns OR sourcetype=zeek_dns
| eval qlen=len(query)
| stats count avg(qlen) as avg_len sum(bytes) as vol dc(query) as unique_subdomains by parent_domain, src_ip
| where unique_subdomains > 200 AND avg_len > 40
| sort - unique_subdomains
```
Hunt indicators: high count of **unique** subdomains under one parent domain, long/high-entropy labels, abnormal ratio of `TXT`/`NULL` queries, and sustained query volume to a newly-seen domain.

**5. Microsoft Purview Detection**
Purview does not inspect raw DNS; pair it with **Microsoft Defender for Endpoint** device network events (`DeviceNetworkEvents` in Advanced Hunting) surfaced through the Defender/Purview portal. Insider Risk Management adds context if the same user also triggered "Data exfiltration" indicators. The primary DNS signal lives in **MDE**, not the Unified Audit Log.

**6. What to Check in the Logs**
Shannon entropy of subdomain labels, query length distribution, count of distinct subdomains per registered domain per host, TXT-record volume, domains with very low prevalence across the fleet, and beacon-like inter-query timing.

**7. Incident Response**
Sinkhole/block the parent domain at the resolver; force all clients through inspected internal resolvers; isolate the querying host via EDR. Assess blast radius by pivoting on every host that resolved the same domain and the total encoded volume transferred.

**8. Forensics**
Preserve resolver query logs, EDR DNS telemetry, host memory (for the resolving process and staged data), Sysmon EID 22, and PCAP if available. On disk, hunt the process performing resolution, its persistence, and any staging file whose size correlates with total bytes tunneled.

---

### 2. ICMP Tunneling

**1. Mechanism & Basics**
ICMP Echo Request/Reply packets contain an arbitrary data field. Tunneling stuffs application data into that field, using ping-shaped traffic as a covert transport between an internal host and an external listener. (MITRE T1095 / T1048)

**2. What is Abused**
The optional/variable **data payload** of ICMP type 8 / type 0 messages, which most networks permit outbound for diagnostics and never inspect.

**3. Why it is Abused**
ICMP is frequently allowed egress, is not tied to a TCP/UDP port (so port-based DLP misses it), generates little suspicion, and is rarely logged at the payload level.

**4. Splunk Detection (Query & Logs)**
Sources: firewall/flow logs, Zeek `conn.log` (proto icmp), Suricata, NetFlow.
```
index=network (proto=icmp OR icmp_type=8)
| stats sum(bytes) as total_bytes count avg(payload_len) as avg_len by src_ip, dest_ip
| where avg_len > 64 OR total_bytes > 1000000
| sort - total_bytes
```
Legit ICMP payloads are small and uniform; hunt for oversized, variable-length, or high-volume echo traffic to a single external peer.

**5. Microsoft Purview Detection**
Not a Purview-native signal. Correlate via **MDE `DeviceNetworkEvents`** (raw ICMP is limited there too) and treat Purview's role as user-context enrichment through Insider Risk Management if the same identity shows other exfil indicators.

**6. What to Check in the Logs**
ICMP payload size anomalies, sustained echo streams to one destination, byte volume far exceeding normal diagnostic pings, and asymmetric request/reply data sizes.

**7. Incident Response**
Block/rate-limit outbound ICMP echo at the egress firewall (allow only where operationally required), isolate the host, and enumerate all external ICMP peers for scope.

**8. Forensics**
Capture PCAP for payload reconstruction, preserve firewall/flow records, image host memory to recover the tunneling process and encryption keys, and identify the staged source data on disk.

---

### 3. HTTP/S Header & Cookie Injection

**1. Mechanism & Basics**
Data is smuggled inside HTTP request metadata — custom headers, oversized `User-Agent`, `Cookie`, or `Referer` values — rather than the visible request body, so body-focused inspection misses it. (MITRE T1071.001 / T1048)

**2. What is Abused**
The extensibility of HTTP headers and cookies. Servers accept arbitrary header names/values, and DLP tooling that only scans POST bodies or form fields never sees the staged payload.

**3. Why it is Abused**
Blends with ordinary web traffic, survives TLS (looks like normal HTTPS), and evades content inspectors focused on payload bodies or file uploads.

**4. Splunk Detection (Query & Logs)**
Sources: proxy logs (`sourcetype=bluecoat|zscaler|squid`), Zeek `http.log`, WAF logs.
```
index=proxy OR sourcetype=zeek_http
| eval ua_len=len(http_user_agent), cookie_len=len(cookie)
| stats max(ua_len) as max_ua max(cookie_len) as max_cookie sum(bytes_out) by src_ip, dest_host
| where max_ua > 512 OR max_cookie > 2048
```
Flag abnormally long UA/Cookie/custom-header values, high-entropy header content, and repeated requests to a single low-reputation host.

**5. Microsoft Purview Detection**
Purview Endpoint DLP can flag the **upload/network egress activity** (`Copied to cloud`, HTTPS upload events) from managed endpoints; correlate with Defender network events. Purview sees *that* a browser/process uploaded, MDE/proxy sees *what the headers carried*.

**6. What to Check in the Logs**
Header length outliers, base64/hex-looking header values, custom X- headers unseen elsewhere in the fleet, and steady request cadence to a new domain.

**7. Incident Response**
Block the destination at the proxy, force header-aware inspection, isolate the source host, and quantify egress volume from proxy byte counters.

**8. Forensics**
Preserve full proxy transaction logs (with header capture if enabled), browser/process artifacts, memory of the sending process, and any local staging file.

---

### 4. NTP Covert Channels

**1. Mechanism & Basics**
NTP packets contain fixed and extension fields (e.g., reference/transmit timestamps, extension/MAC fields) that can be overwritten with data, turning time-sync traffic into a covert channel. (MITRE T1048 / T1071)

**2. What is Abused**
Unused or loosely-validated fields in the NTP packet structure and the near-universal outbound allowance of UDP/123.

**3. Why it is Abused**
NTP is almost always permitted egress, is trivially trusted, has tiny/uniform legitimate payloads (so anomalies stand out only if you look), and is essentially never payload-inspected.

**4. Splunk Detection (Query & Logs)**
Sources: firewall/flow, Zeek/Suricata for UDP/123.
```
index=network (dest_port=123 OR proto=ntp)
| stats count sum(bytes) as vol dc(dest_ip) as servers by src_ip
| where vol > 500000 OR (servers=1 AND count > 5000)
```
Hunt: hosts talking NTP to non-approved time servers, abnormal packet sizes, or high sustained volume to a single external IP.

**5. Microsoft Purview Detection**
No native Purview signal — pure network technique. Purview contributes only identity/behavior context via Insider Risk Management if the actor is otherwise flagged.

**6. What to Check in the Logs**
NTP destinations outside your approved pool, oversized/variable NTP packets, and volume/timing inconsistent with normal sync intervals.

**7. Incident Response**
Restrict outbound NTP to an approved internal time hierarchy only; block direct client-to-Internet UDP/123; isolate offending host.

**8. Forensics**
PCAP for field reconstruction, flow logs, host memory for the tunneling process, and disk staging artifacts.

---

### 5. SSH Tunneling & Reverse SOCKS Proxies

**1. Mechanism & Basics**
SSH multiplexes arbitrary TCP streams inside an encrypted session (local, remote, or dynamic/SOCKS forwarding). A reverse tunnel or dynamic proxy lets an operator pull data through an outbound-initiated, encrypted channel over a permitted port. (MITRE T1572 / T1090)

**2. What is Abused**
Legitimate SSH port-forwarding features and the fact that outbound TCP/22 — or SSH hidden on 443 — is commonly allowed and TLS/SSH-encrypted (opaque to content inspection).

**3. Why it is Abused**
Strong encryption defeats DLP content scanning, dynamic SOCKS enables arbitrary protocol tunneling, and reverse tunnels beat inbound firewall rules by being client-initiated.

**4. Splunk Detection (Query & Logs)**
Sources: Zeek `ssh.log`/`conn.log`, EDR process telemetry, firewall.
```
index=network (dest_port=22 OR service=ssh)
| stats sum(bytes_out) as up sum(bytes_in) as down count by src_ip, dest_ip
| where up > 5000000 AND dest_ip NOT IN (approved_ssh_hosts)
| eval ratio=up/down
```
Also hunt EDR for `ssh -R`, `-D`, `-L`, `plink`, `-N` flags and SSH to unusual external destinations. Long-lived flows with heavy upstream bias are suspicious.

**5. Microsoft Purview Detection**
Purview Endpoint DLP / MDE can surface **process creation of `ssh.exe`/`plink.exe` with forwarding flags** on managed devices (Advanced Hunting `DeviceProcessEvents`). Purview's contribution is the endpoint execution context; the flow itself is Splunk/network territory.

**6. What to Check in the Logs**
Outbound SSH to non-inventory hosts, forwarding flags in command lines, long session durations, upstream-heavy byte ratios, and SSH negotiated on non-22 ports.

**7. Incident Response**
Kill the session, block the destination, isolate host, revoke any keys used, and scope by finding every host that reached the same endpoint.

**8. Forensics**
Preserve `known_hosts`, authorized_keys, shell history, EDR command lines, memory (session keys/process), and network flow records; recover the tunneled data volume from byte counters.

---

### 6. FTP/SFTP/SCP via Native OS Binaries (LotL)

**1. Mechanism & Basics**
Built-in binaries (`ftp.exe`, `scp`, `sftp`, `curl`, `certutil`, PowerShell web clients) transfer files outbound without dropping new tooling, defeating application allow-listing and endpoint blocklists. (MITRE T1048 / T1105 / T1567)

**2. What is Abused**
Trusted, signed, native OS utilities ("living off the land binaries") and their file-transfer capabilities.

**3. Why it is Abused**
No new binary to detect, bypasses application control, signed/trusted so EDR heuristics may ignore it, and uses common ports.

**4. Splunk Detection (Query & Logs)**
Sources: Sysmon EID 1 (process create) + EID 3 (network), EDR process logs.
```
index=edr (process_name IN ("ftp.exe","scp","sftp","curl.exe","certutil.exe","powershell.exe"))
| search (command_line="*-Uri*" OR command_line="*Invoke-WebRequest*" OR command_line="*ftp*" OR command_line="*scp *")
| stats values(command_line) count by host, user, process_name
```
Correlate LotL binary execution with an outbound connection to an external IP shortly after.

**5. Microsoft Purview Detection**
Purview **Endpoint DLP** flags egress of sensitive/labeled files as `File copied to network share` / `Copied to cloud` / removable-media and upload activities; Insider Risk Management raises "Data exfiltration" indicators when a LotL transfer touches classified content. This is one of Purview's strongest lanes because it ties the *binary action* to *labeled data*.

**6. What to Check in the Logs**
Native transfer binaries with network flags, unusual parent processes, off-hours execution, connections to personal/cloud FTP endpoints, and file reads of sensitive shares immediately prior.

**7. Incident Response**
Isolate host, block destination, apply application-control policy to constrain LotL binaries, and identify transferred file set.

**8. Forensics**
PowerShell/console history, Prefetch, ShimCache/Amcache for execution proof, Sysmon EID 1/3, memory, and the source files' access timestamps.

---

### 7. Protocol Switching / WebSockets

**1. Mechanism & Basics**
An HTTP request is upgraded (`Upgrade: websocket`) to a persistent, bidirectional WebSocket channel. Once established, the framed traffic no longer looks like discrete HTTP requests and can carry continuous data streams past request-oriented inspection. (MITRE T1071.001)

**2. What is Abused**
The HTTP `Upgrade` handshake and the persistence/opacity of the resulting `ws://`/`wss://` channel over 80/443.

**3. Why it is Abused**
Survives TLS, evades request/response-based DLP (it's a long-lived frame stream), and blends with legitimate real-time web apps.

**4. Splunk Detection (Query & Logs)**
Sources: proxy/Zeek `http.log`, firewall long-connection records.
```
index=proxy OR sourcetype=zeek_http
| search (http_method=GET AND ("Upgrade: websocket" OR status=101))
| stats count sum(bytes_out) as up by src_ip, dest_host
| where dest_host NOT IN (approved_ws_hosts) AND up > 1000000
```
Hunt HTTP 101 upgrades to low-reputation hosts, unusually long-lived flows, and upstream-heavy volume.

**5. Microsoft Purview Detection**
Endpoint DLP / MDE can flag the **browser or process upload activity** on managed endpoints; the upgrade handshake itself is proxy/network-visible. Purview supplies the user + data-sensitivity context.

**6. What to Check in the Logs**
HTTP 101 responses, `Upgrade`/`Connection: Upgrade` headers to non-standard hosts, persistent flows with sustained upstream bytes, and new/rare WebSocket destinations.

**7. Incident Response**
Block the destination, terminate the session, enforce proxy policies that constrain WebSocket to approved apps, and isolate the host.

**8. Forensics**
Proxy transaction logs, PCAP (frame reconstruction where unencrypted or MITM-inspected), browser artifacts, process memory, and staging files.

---

## Category B — Cloud Control Plane & Storage Abuse

### 8. Object Storage Misconfiguration

**1. Mechanism & Basics**
Object stores (S3 buckets, Azure Blob containers, GCS buckets) are exposed to the public or to unintended principals through overly-permissive ACLs, bucket policies, or IAM bindings, allowing anonymous or cross-account read of sensitive objects. (MITRE T1530)

**2. What is Abused**
Resource-level ACLs/policies, public-access-block misconfiguration, `AllUsers`/`allAuthenticatedUsers` grants, and wildcard IAM principals/actions.

**3. Why it is Abused**
No exploit needed — pure misconfiguration; access can be fully anonymous, leaving little in access logs unless data-access logging is explicitly enabled.

**4. Splunk Detection (Query & Logs)**
Sources: AWS CloudTrail (management + S3 data events), Azure Activity/Storage logs, GCP Audit Logs.
```
index=cloudtrail (eventName IN ("PutBucketPolicy","PutBucketAcl","PutPublicAccessBlock","PutObjectAcl"))
| search (requestParameters.*="*AllUsers*" OR requestParameters.*="*allAuthenticatedUsers*" OR requestParameters.*="*\"Principal\":\"*\"*")
| stats count by userIdentity.arn, requestParameters.bucketName, sourceIPAddress
```
Then correlate anonymous `GetObject` data events (`userIdentity.type=AWSAccount` unauthenticated / high `GetObject` volume from external IPs).

**5. Microsoft Purview Detection**
Purview **Data Map / DLP for cloud** and **Microsoft Defender for Cloud** flag public-exposure of storage and sensitive-data discovery. For Azure specifically, Purview data governance surfaces the classified content; Defender for Cloud raises the *public access* misconfiguration alert. Auditable via the storage account's diagnostic logs.

**6. What to Check in the Logs**
Policy/ACL changes granting public/wildcard access, spikes in anonymous or cross-account `GetObject`/`ListBucket`, access from unexpected geographies/ASNs, and newly created access points.

**7. Incident Response**
Re-enable public-access-block / private ACLs immediately, rotate any exposed secrets in the data, identify every object read while exposed (data-event logs), and notify per breach obligations.

**8. Forensics**
Preserve CloudTrail/Activity/Audit logs (management + data plane), bucket versioning history, access logs, and the policy change timeline for root-cause and exposure-window determination.

---

### 9. Signed URLs / SAS Token Abuse

**1. Mechanism & Basics**
Pre-signed URLs (S3), SAS tokens (Azure), and signed URLs (GCS) grant time-boxed, credential-free access to specific objects. An insider or attacker mints long-lived or broadly-scoped tokens and shares them externally to exfiltrate without triggering normal auth events. (MITRE T1567 / T1530)

**2. What is Abused**
The token-generation capability (`GenerateSignedUrl`, account/service SAS creation) and weak constraints (long expiry, broad scope, no IP restriction).

**3. Why it is Abused**
Downloads via the token look like anonymous HTTPS, bypass IAM audit of the *downloader*, and can be shared out-of-band; SAS creation is often under-logged.

**4. Splunk Detection (Query & Logs)**
Sources: CloudTrail, Azure Storage diagnostic logs (`StorageRead`), GCP audit.
```
index=azure sourcetype=azure:storage
| search authenticationType="SAS"
| stats sum(responseBodySize) as bytes count dc(callerIpAddress) as ips by accountName, objectKey
| where bytes > 50000000 OR ips > 5
```
For AWS, correlate presign creation with subsequent external `GetObject` from unfamiliar IPs.

**5. Microsoft Purview Detection**
Insider Risk Management can flag **anomalous sharing/download** of sensitive Azure content; storage diagnostic logs record `SAS`-authenticated reads. Purview's classification tells you *whether the token exposed labeled data*.

**6. What to Check in the Logs**
SAS/presigned reads from external IPs, tokens with excessive expiry/scope, high download volume per token, and generation events by unusual principals.

**7. Incident Response**
Rotate storage account keys / revoke SAS (key rotation invalidates SAS), tighten stored access policies, restrict by IP, and enumerate objects read via token.

**8. Forensics**
Storage diagnostic logs, key-rotation history, token-generation events, and CDN/access logs to bound the exfiltration window and object set.

---

### 10. Malicious Cloud Data Replication

**1. Mechanism & Basics**
Native replication features (S3 Cross-Region/Cross-Account Replication, Azure object replication, GCS transfer) are configured to continuously copy data to attacker-controlled or unmonitored destinations. (MITRE T1537)

**2. What is Abused**
Replication rules and the IAM roles that permit writing to an external destination bucket/account.

**3. Why it is Abused**
Replication is a trusted, automated background process, persists after initial access, and moves large volumes without per-object user activity.

**4. Splunk Detection (Query & Logs)**
Sources: CloudTrail management events.
```
index=cloudtrail eventName IN ("PutBucketReplication","PutReplicationConfiguration","CreateReplicationConfiguration")
| stats count by userIdentity.arn, requestParameters.bucketName, requestParameters.replicationConfiguration.role
| append [search index=cloudtrail eventName="CreateRole" OR eventName="AttachRolePolicy"]
```
Flag replication targets to external account IDs and newly created cross-account roles.

**5. Microsoft Purview Detection**
Defender for Cloud / Purview data governance detect object-replication config changes on sensitive storage; audit via Azure Activity Log resource-write events on the storage account.

**6. What to Check in the Logs**
New replication rules, destination buckets in foreign accounts/tenants, role trust policies allowing external principals, and sudden replication traffic growth.

**7. Incident Response**
Delete rogue replication rules, revoke the replication role, block external destination account, and quantify already-replicated data.

**8. Forensics**
Replication configuration history, IAM role/trust changes, CloudTrail timeline, and destination inventory (if reachable) for exposure scope.

---

### 11. Backup / Snapshot Sharing

**1. Mechanism & Basics**
Disk/volume snapshots or database backups are shared with — or copied to — an external cloud account, often unencrypted, then restored elsewhere to read the data. (MITRE T1537 / T1578)

**2. What is Abused**
Snapshot `ModifySnapshotAttribute` (add external account), image/AMI sharing, and RDS/backup export permissions.

**3. Why it is Abused**
Bypasses in-place data controls entirely (data leaves as a whole volume), is a legitimate DR operation, and unencrypted snapshots restore anywhere.

**4. Splunk Detection (Query & Logs)**
Sources: CloudTrail.
```
index=cloudtrail eventName IN ("ModifySnapshotAttribute","ModifyImageAttribute","ShareSnapshot","CreateDBSnapshot","ModifyDBSnapshotAttribute")
| search requestParameters.*="*add*" OR requestParameters.*="*all*"
| stats count by userIdentity.arn, requestParameters.snapshotId, sourceIPAddress
```
Highlight snapshots shared to `all` or to unknown account IDs.

**5. Microsoft Purview Detection**
Azure: managed-disk/snapshot export and SAS-based disk access appear in Activity Logs; Defender for Cloud alerts on anomalous disk export. Purview classifies whether the volume held sensitive data.

**6. What to Check in the Logs**
Snapshot attribute changes granting external/`all` access, unencrypted snapshot creation, cross-account copy events, and export-to-URL operations.

**7. Incident Response**
Remove external share permissions, delete rogue copies, enforce snapshot encryption, and identify the target account.

**8. Forensics**
Snapshot lineage/creation history, attribute-change events, encryption status, and the CloudTrail actor timeline.

---

### 12. App Registration / OAuth Token Abuse

**1. Mechanism & Basics**
A malicious or over-permissioned enterprise application (OAuth app / service principal) is consented into the tenant and uses Graph API tokens to read mail, files, and directory data programmatically. (MITRE T1550.001 / T1528 / T1114)

**2. What is Abused**
OAuth consent grants, application permissions (e.g., `Mail.Read`, `Files.Read.All`), client secrets/certificates, and refresh tokens that persist access.

**3. Why it is Abused**
Survives user password resets and MFA (token-based), looks like sanctioned API traffic, and can pull data at scale with a single high-privilege app.

**4. Splunk Detection (Query & Logs)**
Sources: Entra ID sign-in + audit logs ingested to Splunk.
```
index=azuread sourcetype=azure:aad:audit
| search operationName IN ("Add app role assignment*","Consent to application","Add service principal","Add delegated permission grant")
| stats count by targetResources.displayName, initiatedBy.user.userPrincipalName
```
Correlate with high-volume Graph calls from the service principal.

**5. Microsoft Purview Detection**
Unified Audit Log activities: **`Consent to application`**, **`Add app role assignment grant to user`**, **`Add delegated permission grant`**, plus `MailItemsAccessed` for mass mail reads. Insider Risk / Defender for Cloud Apps flag anomalous OAuth apps. This is core Purview UAL territory.

**6. What to Check in the Logs**
Newly consented apps with broad application permissions, admin-consent grants, secrets/certs added to existing apps, and Graph read spikes (`MailItemsAccessed`, file downloads) by a service principal.

**7. Incident Response**
Revoke consent / disable the service principal, remove secrets/certs, revoke refresh tokens, and enumerate all data the app's scopes could read.

**8. Forensics**
Entra audit logs, sign-in logs (token issuance), app manifest/permission history, `MailItemsAccessed` records, and consent timeline for blast-radius.

---

### 13. IaC Secrets Leakage

**1. Mechanism & Basics**
Credentials and data end up in Terraform state files, IaC repos, or CI config — Terraform state stores resource attributes (sometimes secrets) in plaintext, and public repos expose keys. (MITRE T1552.001 / T1552.007)

**2. What is Abused**
Unencrypted/publicly-stored state files, hardcoded secrets in `.tf`/`.yaml`, and world-readable state backends.

**3. Why it is Abused**
State files legitimately contain sensitive attributes, developers commit secrets by mistake, and exposed keys grant direct data access with no exploit.

**4. Splunk Detection (Query & Logs)**
Sources: VCS audit logs, secret-scanner output, cloud auth logs (for leaked-key use).
```
index=cloudtrail
| stats dc(sourceIPAddress) as ips values(sourceIPAddress) by userIdentity.accessKeyId
| where ips > 3
```
Detect a single access key suddenly used from many/foreign IPs = leaked credential. Also ingest GitHub audit + secret-scanning alerts.

**5. Microsoft Purview Detection**
If state/secrets live in M365/Azure DevOps, Purview DLP policies for **credentials/secrets sensitive info types** flag them; Insider Risk flags the commit/share. Otherwise this is cloud-native + VCS territory.

**6. What to Check in the Logs**
State files in public storage, secrets in commit diffs, access keys used from new IPs/ASNs, and impossible-travel on service credentials.

**7. Incident Response**
Rotate every exposed credential immediately, purge secrets from history, move state to encrypted backends with locking, and assess actions taken with the leaked key.

**8. Forensics**
VCS commit history, state backend access logs, cloud API usage of the leaked key, and the exposure window between commit and rotation.

---

### 14. Cloud Database Snapshot Export

**1. Mechanism & Basics**
Managed-database snapshots/exports (RDS, CosmosDB, BigQuery) are exported directly to storage or shared to external accounts, moving whole datasets outside the database's access controls. (MITRE T1537 / T1567)

**2. What is Abused**
Native export/share operations (`StartExportTask`, BigQuery `extract`, Cosmos data migration) and snapshot-sharing permissions.

**3. Why it is Abused**
Exports are legitimate admin features, move bulk data in one operation, and land in storage that may be less monitored than the DB.

**4. Splunk Detection (Query & Logs)**
Sources: CloudTrail / GCP Audit.
```
index=cloudtrail eventName IN ("StartExportTask","ModifyDBSnapshotAttribute","CreateDBSnapshot")
| append [search index=gcp_audit protoPayload.methodName="*jobservice.insert*" OR "*extract*"]
| stats count by user, resourceName, destination
```
Flag exports to external/unfamiliar buckets and snapshot shares to unknown accounts.

**5. Microsoft Purview Detection**
Purview data governance classifies the database content; Azure Activity Log + Defender for Cloud flag anomalous export/migration on Cosmos/SQL. Purview confirms sensitivity of exported data.

**6. What to Check in the Logs**
Export tasks to new destinations, off-hours bulk extracts, snapshot shares to external accounts, and export volume spikes.

**7. Incident Response**
Cancel/revoke exports, remove external snapshot access, restrict export IAM, and quantify exported rows/objects.

**8. Forensics**
Export job history, destination inventory, snapshot lineage, and the control-plane actor timeline.

---

## Category C — Endpoint & Application-Level DLP Bypass

### 15. Steganography

**1. Mechanism & Basics**
Sensitive data is embedded within a carrier file (image, audio, video) so the carrier looks benign to content inspection, then uploaded to an allowed site. (MITRE T1027.003 / T1001.002)

**2. What is Abused**
The redundancy/least-significant-bit capacity of media formats and DLP's tendency to treat images as low-risk.

**3. Why it is Abused**
Carrier passes DLP content scanners (no sensitive keywords visible), blends with normal media uploads, and defeats keyword/regex inspection.

**4. Splunk Detection (Query & Logs)**
Sources: proxy/upload logs, EDR file events.
```
index=proxy http_method=POST content_type IN ("image/*","audio/*")
| stats sum(bytes_out) as up count by src_ip, dest_host, content_type
| where up_per_file_avg_anomaly
```
Behavioral signal only: image uploads with abnormal size, uploads of media to non-media services, or a spike in outbound media following access to sensitive files.

**5. Microsoft Purview Detection**
Content-inspection can't read the hidden payload; rely on **Insider Risk Management** behavioral sequencing — sensitive-file access followed by an upload — and Endpoint DLP upload events. Purview flags the *behavior*, not the stego content.

**6. What to Check in the Logs**
Oversized carrier files, media uploads to unusual destinations, entropy/format anomalies (if you run offline stego analysis), and access-then-upload sequences.

**7. Incident Response**
Isolate host, block destination, retain suspect carriers for offline stego analysis, and review what sensitive data the user recently touched.

**8. Forensics**
Preserve the carrier files, run steganalysis tooling, examine creation tools on disk (Prefetch/Amcache), memory for staging, and the source-data access trail.

---

### 16. Archive Weaponization

**1. Mechanism & Basics**
Data is placed in password-protected, nested, or multi-part archives so content inspectors cannot decompress and scan the payload before it egresses. (MITRE T1560.001 / T1027.010)

**2. What is Abused**
Archive encryption (inspectors can't open it), nesting depth limits, and split-volume formats.

**3. Why it is Abused**
Encrypted archives are opaque to DLP content scanning, nesting exhausts inspection depth, and archives look routine.

**4. Splunk Detection (Query & Logs)**
Sources: EDR file/process events, proxy upload logs.
```
index=edr process_name IN ("7z.exe","winrar.exe","rar.exe","zip.exe","tar")
| search command_line="*-p*" OR command_line="*-hp*" OR command_line="*password*" OR command_line="*-v*"
| stats count values(command_line) by host, user
```
Correlate encrypted-archive creation with a subsequent upload of a large binary blob.

**5. Microsoft Purview Detection**
Endpoint DLP can flag **egress of archive files** and password-protected content; Purview DLP raises alerts when it *cannot inspect* an encrypted archive containing (inferred) sensitive data. Insider Risk sequences archive-then-upload.

**6. What to Check in the Logs**
Archive tools invoked with password/split flags, large encrypted blobs leaving the network, uninspectable-content DLP hits, and staging directories full of split volumes.

**7. Incident Response**
Isolate host, block destination, quarantine archives, and enforce policy blocking encrypted-archive egress where feasible.

**8. Forensics**
Archive files, tool execution artifacts, shell history with flags, memory for passwords, and source-file access timeline.

---

### 17. Alternate Data Streams (ADS)

**1. Mechanism & Basics**
NTFS supports multiple named data streams per file; data hidden in a non-default ADS is invisible to normal directory listings and many tools while remaining readable. (MITRE T1564.004)

**2. What is Abused**
The NTFS `filename:streamname` ADS feature.

**3. Why it is Abused**
Hidden from `dir`/Explorer, overlooked by many DLP/AV engines, and usable to stage data before exfil.

**4. Splunk Detection (Query & Logs)**
Sources: Sysmon EID 15 (FileCreateStreamHash), EID 11, EDR.
```
index=sysmon EventCode=15
| stats count values(TargetFilename) by host, Image
| where match(TargetFilename,":")
```
Sysmon EID 15 specifically logs ADS creation; hunt streams on unusual file types and executables written into streams.

**5. Microsoft Purview Detection**
Endpoint DLP inspects file content but ADS handling is limited; primary signal is **MDE `DeviceFileEvents`** for alternate-stream writes. Purview contributes if the ADS-carrying file is later uploaded (upload activity + Insider Risk).

**6. What to Check in the Logs**
Sysmon EID 15 entries, `:` in target filenames, streams containing executable/large content, and tools like `type`/`Set-Content` writing to streams.

**7. Incident Response**
Isolate host, enumerate and remove malicious streams (`Get-Item -Stream *`), and check for staged data awaiting exfil.

**8. Forensics**
Image the NTFS volume (streams travel with it), parse MFT for `$DATA` attributes, preserve Sysmon EID 15, and correlate with subsequent egress.

---

### 18. Clipboard Hijacking & Text Smuggling

**1. Mechanism & Basics**
Sensitive data is copied to the clipboard and pasted into an unmonitored channel (personal webmail, chat, browser app), bypassing file-based DLP that watches files but not clipboard/paste. (MITRE T1115)

**2. What is Abused**
The OS clipboard and browser paste events into non-corporate web apps.

**3. Why it is Abused**
Many DLP deployments focus on files/uploads and miss in-browser paste; it's fast and leaves few file artifacts.

**4. Splunk Detection (Query & Logs)**
Sources: EDR clipboard/browser telemetry (where available), proxy POSTs to webmail/paste sites.
```
index=proxy dest_host IN ("*pastebin*","*mail.google*","*outlook.live*","*paste*")
http_method=POST
| stats sum(bytes_out) count by src_ip, user, dest_host
```
Behavioral correlation: sensitive-app access followed by POST to personal webmail/paste sites.

**5. Microsoft Purview Detection**
**Endpoint DLP** has explicit **clipboard/paste-to-browser** policy actions and logs `Paste to supported browser` / `Copy to clipboard` restricted activities; Insider Risk flags copy-to-unmanaged. This is a Purview strength — it can *block paste of labeled content into unallowed apps*.

**6. What to Check in the Logs**
Purview clipboard restricted-activity events, paste-to-browser to personal domains, and access-then-paste sequences on sensitive content.

**7. Incident Response**
Enable/enforce Endpoint DLP clipboard controls, isolate host, and review the user's recent sensitive-data access.

**8. Forensics**
Endpoint DLP activity records, browser history/cache for the destination, memory (clipboard contents are volatile — capture early), and app usage timeline.

---

### 19. Encrypted Webmail / Personal Cloud Uploads

**1. Mechanism & Basics**
Data is uploaded to personal webmail or cloud drives over TLS; certificate pinning or unbroken TLS prevents proxy decryption, blinding content inspection. (MITRE T1567.002 / T1048)

**2. What is Abused**
TLS encryption + certificate pinning (defeats SSL inspection) and permitted access to consumer cloud/webmail.

**3. Why it is Abused**
Pinned/encrypted sessions can't be content-inspected, personal cloud is often allowed, and uploads blend with normal web use.

**4. Splunk Detection (Query & Logs)**
Sources: proxy logs, Zeek `ssl.log`/`conn.log`, firewall.
```
index=proxy OR sourcetype=zeek_ssl
| search dest_host IN ("*drive.google*","*dropbox*","*mega.nz*","*wetransfer*","*mail.*")
| stats sum(bytes_out) as up count by src_ip, user, dest_host
| where up > 20000000
```
Since content is opaque, pivot on destination reputation + upstream volume + TLS-inspection-failure (pinning) events.

**5. Microsoft Purview Detection**
**Endpoint DLP** enforces **service-domain / unallowed-browser / cloud-egress** policies at the endpoint *before* encryption, logging `Upload to cloud`/`Copied to cloud` restricted activities. This is Purview's answer to pinning: inspect at the endpoint, not the wire.

**6. What to Check in the Logs**
Large uploads to personal cloud/webmail, TLS-inspection bypass/pinning failures, Endpoint DLP cloud-egress hits, and off-hours upstream spikes.

**7. Incident Response**
Block/allow-list consumer cloud at proxy, enforce Endpoint DLP cloud policies, isolate host, and quantify uploaded volume.

**8. Forensics**
Endpoint DLP records, browser artifacts, proxy byte counters, memory, and source-file access trail.

---

### 20. VDI Pixel Sniffing / OCR Bypass

**1. Mechanism & Basics**
In VDI/remote-desktop, data displayed on screen is captured as pixels (screenshots/screen recording) then OCR'd offline, moving information out visually without a file transfer. (MITRE T1113)

**2. What is Abused**
The screen-rendering channel and the gap between "no file left the VDI" and "the image did."

**3. Why it is Abused**
No file crosses the DLP boundary (only pixels), defeats file/clipboard controls, and is hard to attribute.

**4. Splunk Detection (Query & Logs)**
Sources: EDR on the *endpoint* (screenshot process/API), VDI session logs.
```
index=edr (process_name IN ("SnippingTool.exe","ScreenClippingHost.exe") OR api_call IN ("BitBlt","PrintWindow"))
| stats count by host, user, process_name
| where count > threshold
```
Repeated screen-capture API calls during sensitive VDI sessions are the signal.

**5. Microsoft Purview Detection**
Endpoint DLP can restrict/log **screen capture of protected content** on managed endpoints and Insider Risk flags anomalous capture behavior. Purview cannot see inside pixels but can flag capture actions on labeled content.

**6. What to Check in the Logs**
Screenshot-API/tool usage during sensitive sessions, high capture frequency, and capture followed by an outbound image upload.

**7. Incident Response**
Enforce watermarking/screenshot-blocking in VDI, isolate the client endpoint, and review the session's displayed data.

**8. Forensics**
Endpoint image cache/temp for saved screenshots, capture-tool execution artifacts, VDI session recordings/logs, and memory.

---

### 21. Native Document Obfuscation

**1. Mechanism & Basics**
Data is hidden inside Office documents — in macro code, hidden/white text, custom XML parts, or metadata — so the visible document appears innocuous to inspection. (MITRE T1027)

**2. What is Abused**
The OOXML container's multiple parts (`customXml`, `docProps`, VBA project) and rendering tricks (hidden text, zero-size fonts).

**3. Why it is Abused**
Office files are ubiquitous and trusted, hidden parts evade visual review, and content scanners may not parse every XML part.

**4. Splunk Detection (Query & Logs)**
Sources: mail gateway, proxy uploads, EDR.
```
index=email OR index=proxy
| search attachment_type IN ("docx","xlsx","pptx","docm","xlsm")
| stats avg(attachment_size) as avg count by sender, recipient
| where attachment_size > expected_for_content
```
Signal: documents far larger than their visible content warrants, macro-enabled formats leaving the org, and repeated small docs to one external recipient.

**5. Microsoft Purview Detection**
Purview DLP inspects OOXML content and metadata for sensitive info types across all document parts; Insider Risk flags anomalous document egress. Purview is comparatively strong here because it parses the container, not just the rendered view.

**6. What to Check in the Logs**
Size-vs-content mismatch, macro-enabled formats, hidden custom XML parts, and unusual external recipients.

**7. Incident Response**
Quarantine documents, disable macros via policy, block recipient, and analyze the offending parts offline.

**8. Forensics**
Preserve the document, unzip and inspect all OOXML parts/VBA, examine authoring metadata, and trace the source data embedded.

---

## Category D — Email & Collaboration Platform Leaks

### 22. Transport / Forwarding Rules

**1. Mechanism & Basics**
Exchange transport rules or mailbox inbox/forwarding rules silently blind-copy or forward mail to an external address, creating a persistent, automated leak. (MITRE T1114.003 / T1020)

**2. What is Abused**
Exchange mail-flow (transport) rules, inbox rules (`forward`/`redirect`), and mailbox forwarding SMTP settings.

**3. Why it is Abused**
Fully automated and persistent, invisible to the victim, and processes future mail without further attacker action.

**4. Splunk Detection (Query & Logs)**
Sources: O365 Unified Audit Log ingested to Splunk.
```
index=o365 Operation IN ("New-InboxRule","Set-InboxRule","New-TransportRule","Set-TransportRule","Set-Mailbox")
| search (Parameters="*ForwardTo*" OR Parameters="*RedirectTo*" OR Parameters="*ForwardingSmtpAddress*" OR Parameters="*BlindCopyTo*")
| stats count values(Parameters) by UserId, ClientIP
```
Flag rules pointing to external domains.

**5. Microsoft Purview Detection**
Unified Audit Log operations: **`New-InboxRule`**, **`Set-InboxRule`**, **`New-TransportRule`**, **`Set-Mailbox`** (with `ForwardingSmtpAddress`). Insider Risk and Defender for Office flag auto-forwarding to external recipients. This is a canonical Purview UAL detection.

**6. What to Check in the Logs**
Rules with external forward/redirect targets, rules created by delegates/admins on other mailboxes, hidden/soft-deleted rules, and rule creation from anomalous IPs.

**7. Incident Response**
Remove malicious rules, disable external auto-forwarding org-wide, reset affected credentials/sessions, and review mail already forwarded.

**8. Forensics**
UAL rule-change events, mailbox rule inventory (including hidden rules), message-trace logs for forwarded mail, and sign-in logs for the actor.

---

### 23. Malicious SharePoint/Teams External Sharing

**1. Mechanism & Basics**
Anonymous or external "anyone" links are created to restricted SharePoint/OneDrive/Teams content, granting outside access without formal permission grants. (MITRE T1213 / T1567)

**2. What is Abused**
External-sharing settings and anonymous-link generation.

**3. Why it is Abused**
Sharing is a legitimate everyday action, anonymous links need no recipient authentication, and links can be forwarded freely.

**4. Splunk Detection (Query & Logs)**
Sources: O365 UAL (SharePoint/OneDrive workload).
```
index=o365 Workload IN ("SharePoint","OneDrive")
Operation IN ("AnonymousLinkCreated","SharingInvitationCreated","AddedToSecureLink","SharingSet")
| search TargetUserOrGroupType="Guest" OR LinkType="Anonymous"
| stats count by UserId, ObjectId, SiteUrl
```

**5. Microsoft Purview Detection**
UAL operations: **`AnonymousLinkCreated`**, **`AnonymousLinkUsed`**, **`SharingInvitationCreated`**, **`AddedToSecureLink`**. Insider Risk raises sharing indicators; DLP for SharePoint blocks sharing of labeled content externally. Strong Purview lane.

**6. What to Check in the Logs**
Anonymous links to sensitive sites/libraries, guest additions to restricted sites, `AnonymousLinkUsed` from external IPs, and bulk sharing events.

**7. Incident Response**
Revoke the links, remove guest access, tighten tenant/site external-sharing policy, and review who accessed via the link.

**8. Forensics**
UAL sharing + `AnonymousLinkUsed` records, file-access logs, link inventory, and actor sign-in trail.

---

### 24. eDiscovery / Content Search Abuse

**1. Mechanism & Basics**
Admin-level eDiscovery/Content Search is abused to aggregate mailbox and site data across the org into a single export (PST/export package), which is then removed. (MITRE T1114.002 / T1213)

**2. What is Abused**
Compliance/eDiscovery privileges and the export capability.

**3. Why it is Abused**
A legitimate admin function that can gather enormous scope in one search, and exports can bypass per-item controls.

**4. Splunk Detection (Query & Logs)**
Sources: O365 UAL (eDiscovery activities).
```
index=o365 Workload="SecurityComplianceCenter" OR RecordType="eDiscovery"
Operation IN ("SearchCreated","SearchExported","SearchExportDownloaded","NewComplianceSearch","StartComplianceSearchExport")
| stats count by UserId, CaseId, ClientIP
```

**5. Microsoft Purview Detection**
UAL/eDiscovery activities: **`SearchCreated`**, **`SearchExported`**, **`SearchExportDownloaded`**, **`ViewedSearchExported`**. Purview eDiscovery audit + role-group change monitoring are the primary controls. Insider Risk flags an admin exporting unusually broad data.

**6. What to Check in the Logs**
New eDiscovery role-group members, broad/all-mailbox searches, large export downloads, off-hours export activity, and searches unrelated to any case.

**7. Incident Response**
Revoke eDiscovery roles, delete rogue searches/exports, secure the export download location, and scope aggregated data.

**8. Forensics**
eDiscovery audit trail, export package inventory, role-group change history, and download source IP/timeline.

---

### 25. Personal Device Syncing

**1. Mechanism & Basics**
OneDrive/SharePoint sync clients are configured on unmanaged personal devices, continuously replicating corporate files to a device outside org control. (MITRE T1567.002 / T1005)

**2. What is Abused**
Sync-client provisioning on non-domain/unmanaged endpoints and permissive conditional-access.

**3. Why it is Abused**
Sync is a sanctioned feature, runs continuously in the background, and lands data on a device the org can't wipe or inspect.

**4. Splunk Detection (Query & Logs)**
Sources: O365 UAL + Entra sign-in (device compliance).
```
index=o365 Operation IN ("FileSyncDownloadedFull","FileSyncUploadedFull")
| join UserId [search index=azuread deviceDetail.isManaged=false OR deviceDetail.isCompliant=false]
| stats sum(count) as synced by UserId, deviceDetail.deviceId
```
Signal: bulk sync from a device flagged unmanaged/non-compliant.

**5. Microsoft Purview Detection**
UAL: **`FileSyncDownloadedFull`** / **`FileSyncUploadedFull`**. Combine with Entra Conditional Access device state; Insider Risk flags download to unmanaged devices; Endpoint DLP + app-enforced restrictions constrain sync on unmanaged endpoints.

**6. What to Check in the Logs**
Full-sync events from unmanaged/non-compliant devices, new device registrations preceding a sync burst, and large-volume downloads.

**7. Incident Response**
Block sync on unmanaged devices via Conditional Access / app-enforced restrictions, revoke sessions, and quantify synced content.

**8. Forensics**
UAL sync events, device inventory/registration logs, conditional-access evaluation logs, and file-access scope.

---

### 26. Teams/Slack Webhook Exploitation

**1. Mechanism & Basics**
Incoming/outgoing chat webhooks (Teams connectors, Slack webhooks) are abused to push structured data out to attacker-controlled endpoints via simple HTTP POSTs. (MITRE T1567 / T1102)

**2. What is Abused**
Webhook URLs (bearer-like secrets in the URL) and connector/app configuration.

**3. Why it is Abused**
Webhook traffic to `*.slack.com`/`*.office.com` looks legitimate, needs no user auth beyond the URL, and automates data push.

**4. Splunk Detection (Query & Logs)**
Sources: proxy logs, Teams/Slack audit logs.
```
index=proxy dest_host IN ("hooks.slack.com","*.webhook.office.com","*.logic.azure.com")
http_method=POST
| stats sum(bytes_out) count by src_ip, user, uri_path
| where count > threshold OR bytes_out > large
```
Also ingest Slack/Teams audit for webhook/connector creation.

**5. Microsoft Purview Detection**
UAL captures **connector/app additions** in Teams (`BotAddedToTeam`, connector config); Insider Risk + Defender for Cloud Apps flag anomalous outbound app data flows. Purview classifies whether posted content was sensitive.

**6. What to Check in the Logs**
New webhook/connector creation, high-volume POSTs to webhook endpoints, structured/sensitive data in payloads, and off-hours automation.

**7. Incident Response**
Revoke/rotate webhook URLs, remove rogue connectors/apps, restrict connector creation, and review posted content.

**8. Forensics**
Chat-platform audit logs, webhook configuration history, proxy POST records, and payload capture where inspected.

---

## Category E — Advanced & Living off the Land Techniques

### 27. Git Repository Exfiltration

**1. Mechanism & Basics**
Corporate source/data is pushed to a personal public/private repo on GitHub/GitLab/Bitbucket, using ordinary `git push` over HTTPS/SSH to move data out. (MITRE T1567 / T1213.003)

**2. What is Abused**
Git remotes to external hosting and permitted developer egress to code-hosting domains.

**3. Why it is Abused**
Git traffic is expected from developer hosts, encrypted, and blends with normal workflow; large history can leave in one push.

**4. Splunk Detection (Query & Logs)**
Sources: proxy/Zeek, EDR process events, VCS audit.
```
index=proxy dest_host IN ("github.com","gitlab.com","bitbucket.org")
| stats sum(bytes_out) as up count by src_ip, user, dest_host
| where up > 20000000 AND user NOT IN (approved_devs) 
```
Correlate `git push` to non-corporate remotes (EDR command line: `git remote add`, push URLs to personal orgs).

**5. Microsoft Purview Detection**
If repos/data live in Azure DevOps or M365, Purview DLP + Insider Risk flag the egress; on managed endpoints Endpoint DLP flags `git`/upload to unallowed code-hosting domains. Otherwise this is proxy + VCS-audit territory.

**6. What to Check in the Logs**
Pushes to personal/external remotes, large upstream volume to code hosts, new remotes added, and repos created just before a push.

**7. Incident Response**
Block/allow-list code-hosting domains, request takedown of external repo, revoke tokens/keys, and enumerate pushed content/history.

**8. Forensics**
Local `.git/config` (remotes), reflog, shell history, proxy byte counters, and EDR command lines.

---

### 28. DNS Query-String Data Staging

**1. Mechanism & Basics**
A refinement of DNS tunneling: data is chunked and encoded into a sequence of unique subdomain labels, each query staging one piece to the attacker's authoritative server, reassembled server-side. (MITRE T1048.003 / T1071.004)

**2. What is Abused**
The uniqueness of each subdomain lookup (guaranteeing delivery to the authoritative NS) and DNS's lack of payload inspection.

**3. Why it is Abused**
Extremely stealthy low-and-slow transfer, bypasses egress controls, and blends into cache-miss resolution noise.

**4. Splunk Detection (Query & Logs)**
Sources: Sysmon EID 22, Zeek `dns.log`, resolver logs.
```
index=dns
| eval sub=mvindex(split(query,"."),0)
| stats dc(query) as unique_subs avg(len(sub)) as avg_label_len count by parent_domain, src_ip
| where unique_subs > 300 AND avg_label_len > 30
```
Key differentiator from generic tunneling: extremely high count of one-time-use unique subdomains under a single parent.

**5. Microsoft Purview Detection**
Not Purview-native — this is DNS/MDE (`DeviceNetworkEvents`) territory; Purview only enriches with user risk context.

**6. What to Check in the Logs**
Monotonic/sequenced subdomain patterns, near-100% cache-miss rate to one domain, high unique-subdomain cardinality per host, and steady beacon timing.

**7. Incident Response**
Sinkhole the parent domain, route clients through inspected resolvers, isolate host, and estimate staged volume from query count × payload-per-label.

**8. Forensics**
Resolver/EDR DNS logs, PCAP, host memory for the staging process, and reconstruct total transferred bytes from query cardinality.

---

### 29. Living off the Cloud (rclone/AzCopy)

**1. Mechanism & Basics**
Legitimate multi-cloud transfer tools (`rclone`, `AzCopy`, `Cyberduck`, `gsutil`, `s3 sync`) move bulk data to attacker-controlled cloud storage, bypassing endpoint blocklists that target malware rather than admin tools. (MITRE T1567.002 / T1048)

**2. What is Abused**
Trusted, signed transfer utilities and their support for arbitrary cloud backends over TLS.

**3. Why it is Abused**
Legitimate tools evade AV/blocklists, TLS defeats content inspection, and they're optimized for fast bulk transfer.

**4. Splunk Detection (Query & Logs)**
Sources: EDR process + network, proxy.
```
index=edr process_name IN ("rclone.exe","azcopy.exe","gsutil","aws.exe","cyberduck.exe","s5cmd")
| search command_line IN ("*copy*","*sync*","*--config*","*remote*")
| stats values(command_line) sum(bytes_out) count by host, user
```
Correlate tool execution with large outbound TLS transfers to cloud endpoints.

**5. Microsoft Purview Detection**
Endpoint DLP flags **egress of sensitive files via these processes** and to unallowed cloud service domains (`Copied to cloud`/upload restricted activity); Insider Risk sequences sensitive-access → cloud-tool transfer. Purview ties the tool to labeled data.

**6. What to Check in the Logs**
Cloud-transfer tool execution (often unusual on user endpoints), `rclone` config/remote setup, large upstream to cloud, and off-hours bulk sync.

**7. Incident Response**
Application-control to block these tools on non-admin endpoints, block destination cloud, isolate host, and quantify transferred data.

**8. Forensics**
`rclone.conf`/tool config (remote + credentials), execution artifacts (Prefetch/Amcache), command history, proxy/flow byte counters, and memory.

---

### 30. Supply Chain / CI-CD Pipeline Exfiltration

**1. Mechanism & Basics**
A compromised build runner, pipeline step, or dependency exfiltrates environment variables, secrets, and source code during CI/CD execution — often to an external endpoint invoked from a malicious build step. (MITRE T1195 / T1552.007 / T1567)

**2. What is Abused**
Pipeline access to secrets/env vars, self-hosted runner egress, and the trust placed in build steps and third-party actions/dependencies.

**3. Why it is Abused**
Pipelines legitimately hold high-value secrets, runners have broad egress, and malicious steps hide among normal build activity.

**4. Splunk Detection (Query & Logs)**
Sources: CI/CD audit logs (GitHub Actions/GitLab CI/Azure Pipelines), runner host EDR, egress proxy.
```
index=cicd OR index=edr host IN (build_runners)
| search (command_line="*curl*" OR command_line="*wget*" OR command_line="*nc *" OR command_line="*base64*" OR command_line="*env*")
| stats values(command_line) by pipeline, host, dest_ip
| append [search index=vcs Operation="workflow_modified" OR "action_added"]
```
Flag pipeline edits adding network calls, new third-party actions, and runner egress to non-artifact endpoints.

**5. Microsoft Purview Detection**
Where Azure DevOps is in scope, Purview DLP + audit surface secret exposure and repo egress; otherwise this is CI/CD-audit + cloud + EDR territory. Purview enriches with sensitivity of leaked repo data.

**6. What to Check in the Logs**
Unexpected outbound calls from build steps, new/modified workflows and third-party actions, env-var dumps, secret access spikes, and self-hosted runner connections to unknown hosts.

**7. Incident Response**
Pause pipelines, rotate all pipeline secrets/tokens, remove malicious steps/dependencies, pin trusted action versions, and audit artifacts.

**8. Forensics**
Pipeline run logs, workflow change history, runner host artifacts/memory, dependency lockfile diffs, and secret-access audit for the exposure window.

---

## MITRE ATT&CK Mapping

| # | Technique | Primary ATT&CK ID(s) |
|---|-----------|----------------------|
| 1 | DNS Tunneling | T1071.004, T1048.003 |
| 2 | ICMP Tunneling | T1095, T1048 |
| 3 | HTTP Header/Cookie Injection | T1071.001, T1048 |
| 4 | NTP Covert Channel | T1071, T1048 |
| 5 | SSH Tunneling / SOCKS | T1572, T1090 |
| 6 | FTP/SCP LotL | T1048, T1105, T1567 |
| 7 | WebSockets | T1071.001 |
| 8 | Object Storage Misconfig | T1530 |
| 9 | Signed URLs / SAS | T1567, T1530 |
| 10 | Cloud Replication | T1537 |
| 11 | Snapshot Sharing | T1537, T1578 |
| 12 | OAuth / App Abuse | T1550.001, T1528, T1114 |
| 13 | IaC Secrets | T1552.001, T1552.007 |
| 14 | DB Snapshot Export | T1537, T1567 |
| 15 | Steganography | T1027.003, T1001.002 |
| 16 | Archive Weaponization | T1560.001, T1027.010 |
| 17 | Alternate Data Streams | T1564.004 |
| 18 | Clipboard Hijacking | T1115 |
| 19 | Encrypted Webmail/Cloud | T1567.002, T1048 |
| 20 | VDI Pixel/OCR | T1113 |
| 21 | Document Obfuscation | T1027 |
| 22 | Forwarding/Transport Rules | T1114.003, T1020 |
| 23 | External Sharing | T1213, T1567 |
| 24 | eDiscovery Abuse | T1114.002, T1213 |
| 25 | Personal Device Sync | T1567.002, T1005 |
| 26 | Chat Webhooks | T1567, T1102 |
| 27 | Git Exfiltration | T1567, T1213.003 |
| 28 | DNS Query Staging | T1048.003, T1071.004 |
| 29 | Living off the Cloud | T1567.002, T1048 |
| 30 | CI/CD Exfiltration | T1195, T1552.007, T1567 |

---

## General Hunting Baselines

Detection quality across every technique above depends on establishing baselines first:

- **Egress inventory:** Know your approved destinations (DNS servers, NTP pool, SSH hosts, cloud tenants, code-hosting orgs). Everything above compares against these allow-lists.
- **Volume baselines:** Per-host and per-user normal upstream byte volumes, by hour. Exfiltration is often a *volume + destination-novelty* anomaly, not a signature.
- **Enable the right logs:** DNS query logging (Sysmon EID 22 / resolver logs), Sysmon EID 15 (ADS), cloud **data-plane** events (S3 data events, Azure Storage diagnostics — off by default), and the M365 **Unified Audit Log** with adequate retention.
- **Correlate access→egress sequences:** The strongest insider signal is *sensitive-data access shortly followed by an egress action* — the core logic behind Purview Insider Risk Management.
- **Splunk vs Purview division of labor:** Splunk/network telemetry catches the *wire* (protocols, tunnels, volumes, cloud control-plane API calls). Purview catches the *M365 governance plane* (sharing, forwarding, sync, clipboard, labeled-content egress). Neither alone is complete; correlate identities across both.

---

## Contributing

This is a living document. Suggested contribution format:

1. Keep the 8-point framework intact for any new technique.
2. Map every new entry to MITRE ATT&CK.
3. Keep detection content **conceptual** (query outlines, event names, artifacts) — do not add operational offensive tooling or working exfiltration payloads.
4. Cite the authoritative log source precisely and distinguish Splunk (wire/host) from Purview (M365 governance).

```
├── DLP_Exfiltration_Detection_Registry.md   # this file
├── README.md                                # overview / quick start
└── LICENSE
```

---

*Defensive reference for authorized detection-engineering, threat-hunting, and DFIR use only.*
