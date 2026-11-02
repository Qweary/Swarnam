# Reconnaissance Findings

Maintained by RECON-001. Contains structured results from all reconnaissance operations. EXPLOIT-001, LATERAL-001, and OPS-001 read this file to inform attack planning and prioritization.

## Scan Output Directory

Raw scan output files are stored in coordination/scans/. Use consistent naming: discovery-teamN, services-teamN, full-teamN, smb-teamN, web-teamN, etc.

## Host Inventory (Live — Updated by RECON-001 during operations)

**Instructions for RECON-001:** Add confirmed scan results below. Mark entries as CONFIRMED when directly observed. If entry matches an ASSUMED entry above, update the Confidence column but keep it in this section, not the assumed section.

| IP | Hostname | Group | OS Fingerprint | Open Ports (Service Versions) | Identified Vulns/Misconfigs | Attack Priority | Notes |
|----|----------|------|----------------|-------------------------------|----------------------------|-----------------|-------|
| | | | | | | | |

## Active Directory Domains

| Domain | DC IP(s) | Functional Level | Users Enumerated | Groups Enumerated | Trust Relationships | Notes |
|--------|----------|------------------|------------------|-------------------|---------------------|-------|
| | | | | | | |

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
