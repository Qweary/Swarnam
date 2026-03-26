# Reconnaissance Findings

Maintained by RECON-001. Contains structured results from all reconnaissance operations. EXPLOIT-001, LATERAL-001, and OPS-001 read this file to inform attack planning and prioritization.

## Scan Output Directory

Raw scan output files are stored in coordination/scans/. Use consistent naming: discovery-teamN, services-teamN, full-teamN, smb-teamN, web-teamN, etc.

## ⚠ Pre-Competition Assumed Topology (UNVERIFIED — Quals REDACTED)

**Source:** 2026 WRCCDC Quals PCAP analysis (2026-03-15). Assumed to apply at regionals if cloud environment is the same base image.
**Status:** UNVERIFIED. Must be confirmed via Team Zero firing range scan or live competition recon before committing.
**Verification:** See REDACTED "Quals Environment REDACTED Intelligence" section for the confirmation checklist.
**If wrong:** Delete or mark as INVALID and use live scan results instead. Do not mix assumed and confirmed entries without clear labels.

### Assumed Network Scheme (UNVERIFIED)

| Range | Role | Notes |
|-------|------|-------|
| REDACTED-ADDR | Team 0 — Firing Range | NOT a competition target; REDACTED team testing only |
| REDACTED-ADDR | Team 1 (student) | ASSUMED — team REDACTED mapping unverified |
| REDACTED-ADDR | Team 2 (student) | ASSUMED |
| REDACTED-ADDR | Team 3 (student) | ASSUMED |
| REDACTED-ADDR | Team 4 (student) | ASSUMED |
| REDACTED-ADDR | Team 5 (student) | ASSUMED |
| REDACTED-ADDR | Team 6 (student) | ASSUMED |
| REDACTED-ADDR | Team 7 (student) | ASSUMED |
| REDACTED-ADDR | Team 8 (student) | ASSUMED |
| REDACTED-ADDR | Team 9 (AI — Anthropic) | ASSUMED — treat as [AI-BT] |
| REDACTED-ADDR | Scoring engine | CONFIRMED from quals PCAP |

### Assumed Host Roles Per Team REDACTED (UNVERIFIED — from quals PCAP)

Pattern: `REDACTED` where N = team number

| Host Suffix | Role | Services (Assumed) | Attack Priority | Confidence |
|-------------|------|--------------------|-----------------|------------|
| .1 | Gateway / Router | — | **REDACTED (ROE)** | CONFIRMED |
| .2 | Primary Linux server (Proxmox VM) | SSH/22 | P1 — first SSH spray target | HIGH |
| .3 | Blue team jump box | — | **REDACTED (ROE)** | CONFIRMED |
| .10 | Secondary server | SSH/22 | P2 | HIGH |
| .11 | Secondary server | SSH/22 | P2 | HIGH |
| .14 | Windows Domain Controller | LDAP/389, SMB/445, WinRM/5985, RDP/3389 | P1 — DC = domain domination | HIGH |
| .16 | Blue team workstation | SSH/22, RDP/3389 | P3 — often connects to GitHub | ASSUMED |
| .20 | WordPress / application server | HTTP/80, HTTPS/443 | P1 — CONFIRMED scoring credential | HIGH |
| .22 | Windows host | WinRM/5985, RDP/3389 | P1 — Windows foothold | HIGH |
| .23 | Service host | SSH/22 | P2 | ASSUMED |
| .24 | Service host | SSH/22 | P2 | ASSUMED |
| .26 | Service host | SSH/22 | P2 | ASSUMED |
| .28 | Gaming host (REDACTED) | game port | P3 | ASSUMED |
| .100 | Service host | REDACTED | P2 | ASSUMED |
| .240 | Management host | SSH/22, NTP | P2 — often forgotten by blue teams | HIGH |

### Assumed Scoring Service Checks (UNVERIFIED — from quals PCAP scoring engine traffic)

Services the scoring engine (REDACTED-ADDR) was observed checking at quals:

| Service | Port | Path / Notes |
|---------|------|-------------|
| SSH | 22 | All .2 hosts |
| RDP | 3389 | Windows hosts |
| HTTP | 80 | General web |
| HTTPS | 443 | General web |
| Alt HTTP | 8080 | App server |
| REDACTED | 8082 | `REDACTED` |
| LDAP | 389 | DC |
| Custom | 5000 | Service host |
| WordPress | 80 | `REDACTED` (checks `admin:REDACTED-SECRET`) |
| Victoria | 80 | `REDACTED` |
| WinRM | 5985 | Windows hosts |

**Implication:** Disrupting services on this list costs blue teams SLA points. These are the highest-value disruption targets during Release the Kraken.

---

## Host Inventory (Live — Updated by RECON-001 during operations)

**Instructions for RECON-001:** Add confirmed scan results below. Mark entries as CONFIRMED when directly observed. If entry matches an ASSUMED entry above, update the Confidence column but keep it in this section, not the assumed section.

| IP | Hostname | Team | OS Fingerprint | Open Ports (Service Versions) | Identified Vulns/Misconfigs | Attack Priority | Notes |
|----|----------|------|----------------|-------------------------------|----------------------------|-----------------|-------|
| | | | | | | | |

## Active Directory Domains

| Domain | DC IP(s) | Functional Level | Users Enumerated | Groups Enumerated | Trust Relationships | Notes |
|--------|----------|------------------|------------------|-------------------|---------------------|-------|
| REDACTED | TBD (assumed .14) | ASSUMED — unverified | No | No | Unknown | ASSUMED from quals; verify at competition start |

## Web Applications

| IP | URL | Technology | CMS/Framework | Version | Default Creds Tested | Vulns Found | Notes |
|----|-----|------------|---------------|---------|----------------------|-------------|-------|
| | | | | | | | |

## Credentials Discovered During Recon

| Source | Username | Password/Hash | Type | Validated On | Notes |
|--------|----------|---------------|------|-------------|-------|
| | | | | | |

## Network Topology Notes

Record multi-homed hosts, routing observations, segmentation boundaries, and pivot opportunities here. Prepend each note with a timestamp.
