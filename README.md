# DLP Exfiltration & Detection Registry

A defensive DFIR / detection-engineering reference documenting **30 data-exfiltration and DLP-bypass techniques**, each analyzed with an 8-point framework spanning **detection (Splunk + Microsoft Purview)**, **incident response**, and **forensics**.

## What's inside

📄 **[`DLP_Exfiltration_Detection_Registry.md`](./DLP_Exfiltration_Detection_Registry.md)** — the full registry.

Five categories:

| Category | Techniques |
|----------|-----------|
| **A — Network & Protocol** | DNS/ICMP/NTP tunneling, HTTP header smuggling, SSH/SOCKS, LotL transfers, WebSockets |
| **B — Cloud Control Plane** | Storage misconfig, SAS/signed URLs, replication, snapshot sharing, OAuth abuse, IaC secrets, DB export |
| **C — Endpoint / App DLP Bypass** | Steganography, archive weaponization, NTFS ADS, clipboard, encrypted uploads, VDI OCR, doc obfuscation |
| **D — Email & Collaboration** | Forwarding rules, external sharing, eDiscovery abuse, personal sync, chat webhooks |
| **E — Advanced / LotL** | Git exfiltration, DNS staging, rclone/AzCopy, CI/CD pipeline exfiltration |

Each technique includes: mechanism, what's abused, attacker motivation, conceptual Splunk SPL, exact Purview audit activities, log-hunting artifacts, IR steps, and forensic preservation guidance. All entries are mapped to **MITRE ATT&CK**.

## Scope & intended use

This is **blue-team** material for SOC analysts, detection engineers, threat hunters, and DFIR responders. Mechanism descriptions are kept at the conceptual level required to detect and investigate — there are no operational offensive payloads. Use only on systems you are authorized to defend.

## Key design principle

> **Splunk** sees the *wire and host* (protocols, tunnels, volumes, cloud control-plane API calls).
> **Purview** sees the *M365 governance plane* (sharing, forwarding, sync, clipboard, labeled-content egress).
> Neither is complete alone — correlate identities across both.

## License

MIT — see [LICENSE](./LICENSE).
