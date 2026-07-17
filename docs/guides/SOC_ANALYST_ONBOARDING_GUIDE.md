# SOC Analyst Onboarding Guide
Version 1.0
Audience: SOC Analysts, Tier 1–3
Prerequisites: Basic security knowledge, CLI familiarity, access to Ciicerone environment

## Table of Contents

1. What Is Ciicerone Blue Team?
2. Architecture Overview
3. Environment Setup
4. Your First Day: Verification & Connectivity
5. Core Modules — Deep Dive

---

## 1. What Is Ciicerone Blue Team?

Ciicerone Blue Team is the defensive operations module of the Ciicerone AI-powered threat simulation platform. It gives SOC analysts a unified toolkit covering:

- **SIEM integration** — query logs and alerts from Splunk, Elastic, Microsoft Sentinel, or QRadar
- **IDS/IPS detection** — Snort/Suricata-style rule engine with 10 pre-built detection rules
- **EDR monitoring** — endpoint process, file, registry, and network connection monitoring
- **Alert triage** — automated prioritization (P1–P4), false positive reduction, and recommended actions
- **Incident response** — NIST 800-61 playbooks for intrusion, malware, phishing, data breach, and DDoS
- **Threat hunting** — MITRE ATT&CK hypothesis-based hunting with 8 pre-built hypotheses
- **Log analysis** — multi-source parsing (Linux auth, syslog, Windows security, Apache, Nginx) with correlation
- **Digital forensics** — evidence collection, chain of custody, hash verification, and timeline reconstruction

All capabilities are accessible via CLI (`ciicerone blue-team`) and REST API.

## 2. Architecture Overview

The platform layers a SOC analyst workstation (CLI and REST API) on top of the core Blue Team engine, which is composed of independent modules — SIEM Simulator, IDS Detector, EDR Agent, Triage Engine, Incident Response, Threat Hunter, Log Analyzer, Forensics Collector, and the Detection Rule Generator. The Blue Team engine connects outward to external SIEM platforms (Splunk, Elastic, Sentinel, QRadar, or a generic endpoint).

### Key Design Principles

- **Simulator-first:** every module works without a real SIEM connected. The SIEMSimulator provides simulated logs and alerts for training and testing.
- **Real SIEM optional:** when `SIEM_PLATFORM` and `SIEM_URL` environment variables are set, the system connects to your actual SIEM (Splunk, Elastic, Sentinel, or QRadar).
- **MITRE ATT&CK throughout:** every alert, hunt, and incident maps to MITRE ATT&CK techniques.
- **NIST 800-61 IR:** incident response playbooks follow the lifecycle Preparation → Detection → Containment → Eradication → Recovery → Post-Incident.

## 3. Environment Setup

### 3.1 Prerequisites

- Python 3.10+
- Ciicerone installed (`pip install -e .` or `poetry install`)
- Environment variables configured (see `.env.example`)

### 3.2 Environment Variables

Configure these in your `.env` file or shell environment:

```bash
# === SIEM Configuration (optional — simulator works without these) ===

# Platform: splunk, elastic, sentinel, qradar, generic
SIEM_PLATFORM=sentinel
SIEM_URL=https://api.loganalytics.io/v1/workspaces/your-workspace-id
SIEM_API_TOKEN=your-api-token          # For Splunk, Elastic, QRadar
SIEM_USERNAME=your-username             # For Splunk, Elastic (if not using token)
SIEM_PASSWORD=your-password             # For Splunk, Elastic (if not using token)
SIEM_INDEX=main                         # Default index/namespace

# === Microsoft Sentinel (if using Sentinel) ===
# Auth uses AzureCliCredential automatically — run `az login` first
# SIEM_URL format: https://api.loganalytics.io/v1/workspaces/{workspaceId}

# === Logging ===
CIICERONE_LOG_LEVEL=INFO                # DEBUG, INFO, WARNING, ERROR
CIICERONE_LOG_FORMAT=json               # json or text
```

### 3.3 Verify Installation

```bash
# Check Ciicerone is installed
ciicerone --version

# Check blue-team command is available
ciicerone blue-team --help
```

You should see SIEM, IDS, EDR, incident response, threat hunting, log analysis, alert triage, and digital forensics capabilities listed.

## 4. Your First Day: Verification & Connectivity

### Step 1: Check the Blue Team Dashboard

```bash
ciicerone blue-team dashboard
```

This shows a summary of all blue team components, including log/alert counts for SIEM, IDS, and EDR, open incidents, hunt results, and triage stats.

**Note:** If SIEM shows "simulator," no real SIEM is connected. This is normal for first-time setup.

### Step 2: Test SIEM Connectivity (if configured)

```bash
ciicerone blue-team siem connect
```

With a connected SIEM you'll see a confirmation of the platform and URL. If no SIEM is configured, the CLI tells you which environment variables to set and lists the supported platforms: splunk, elastic, sentinel, qradar, generic.

### Step 3: Explore Available Components

```bash
# List all blue team subcommands
ciicerone blue-team --help

# Explore each module
ciicerone blue-team siem --help
ciicerone blue-team ids --help
ciicerone blue-team edr --help
ciicerone blue-team incident --help
ciicerone blue-team hunt --help
ciicerone blue-team logs --help
ciicerone blue-team triage --help
ciicerone blue-team forensics --help
```

## 5. Core Modules — Deep Dive

### 5.1 SIEM Operations

The SIEM module is your primary window into security events. It connects to real SIEM platforms or falls back to a built-in simulator.

#### Supported Platforms

| Platform | Auth Method | Environment Variables |
|----------|-------------|----------------------|
| Splunk | Bearer token or Basic auth | `SIEM_PLATFORM=splunk`, `SIEM_URL`, `SIEM_API_TOKEN` |
| Elastic Security | API key or Basic auth | `SIEM_PLATFORM=elastic`, `SIEM_URL`, `SIEM_API_TOKEN` |
| Microsoft Sentinel | Azure CLI credential (auto-refresh) | `SIEM_PLATFORM=sentinel`, `SIEM_URL`, run `az login` |
| IBM QRadar | SEC token | `SIEM_PLATFORM=qradar`, `SIEM_URL`, `SIEM_API_TOKEN` |
| Generic | Bearer token | `SIEM_PLATFORM=generic`, `SIEM_URL`, `SIEM_API_TOKEN` |

#### Commands

```bash
# Test connectivity
ciicerone blue-team siem connect

# Search for failed logins in the last hour
ciicerone blue-team siem search -q "failed login" -h 1 -l 100

# Search with JSON output (for piping to other tools)
ciicerone blue-team siem search -q "T1003" -h 24 -j

# Get all critical alerts
ciicerone blue-team siem alerts -s critical -l 50

# Get new (unacknowledged) alerts
ciicerone blue-team siem alerts --status new

# View SIEM statistics
ciicerone blue-team siem stats
```

#### How It Works

The `SIEMClient` (`ciicerone/integrations/siem_client.py`) is an async HTTP client that:
- Reads platform config from environment variables
- Builds platform-specific auth headers (Bearer, Basic, API key, SEC, Azure AD)
- Translates queries into platform-specific API calls
- Returns normalized `SIEMEvent` and `SIEMAlert` objects

For Sentinel specifically, it uses `AzureCliCredential` for automatic token refresh and queries the Log Analytics API at `/v1/workspaces/{workspaceId}/query` with GET parameters.

When no SIEM is configured, the `SIEMSimulator` (`ciicerone/defense/blue_team/siem_simulator.py`) provides:
- Simulated log ingestion
- Correlation rules that generate alerts
- Alert lifecycle management (new → acknowledged → resolved)
- Statistics/reporting

### 5.2 IDS/IPS Detection

The IDS module simulates a Snort/Suricata-style network detection engine with pre-built rules mapped to MITRE ATT&CK.

#### Pre-Built Detection Rules

| Rule ID | Name | Severity | MITRE | Port |
|---------|------|----------|-------|------|
| IDS-001 | SQL Injection | critical | T1190 | 80/443 |
| IDS-002 | XSS Attempt | high | T1185 | 80/443 |
| IDS-003 | Directory Traversal | high | T1083 | 80/443 |
| IDS-004 | Command Injection | critical | T1059 | 80/443 |
| IDS-005 | SSH Brute Force | high | T1110 | 22 |
| IDS-006 | HTTP Brute Force | high | T1110 | 80/443 |
| IDS-007 | RDP Brute Force | high | T1110 | 3389 |
| IDS-008 | DNS Exfiltration | critical | T1048 | 53 |
| IDS-009 | C2 Beacon | high | T1071 | — |
| IDS-010 | Credential Dumping (LSASS) | critical | T1003 | — |

#### Commands

```bash
# Inspect a packet against IDS rules
ciicerone blue-team ids inspect \
  --protocol tcp \
  --src-ip 10.0.0.5 \
  --src-port 12345 \
  --dest-ip 192.168.1.10 \
  --dest-port 80 \
  --payload "GET /?id=1' OR '1'='1"

# List all IDS rules
ciicerone blue-team ids rules

# View IDS statistics
ciicerone blue-team ids stats
```

#### When to Use

- Simulate network traffic inspection during threat hunts
- Validate detection coverage for specific attack patterns
- Test new detection rules before deploying to production IDS
- Training scenarios — show analysts what alerts look like for specific attacks

### 5.3 EDR Endpoint Monitoring

The EDR module monitors endpoint activity for suspicious processes, file modifications, registry changes, and network connections.

#### What It Detects

**Suspicious processes (by name):** mimikatz, procdump, pwdump, hashcat, john, hydra, medusa, ncat, netcat, nmap, masscan, responder, impacket, crackmapexec, evil-winrm, bloodhound, sharpshound, rubeus, kekeo, lsassy.

**Selected Suspicious Command-Line Patterns**

| Pattern | MITRE | Severity |
|---------|-------|----------|
| PowerShell encoded command (`-enc`) | T1059 | high |
| PowerShell execution policy bypass | T1059 | high |
| CertUtil for file decoding | T1105 | medium |
| Registry hive dumping (`reg save HKLM`) | T1003 | critical |
| NTDS.dit extraction | T1003 | critical |
| Volume shadow copy deletion | T1490 | critical |
| Mimikatz invocation | T1003 | critical |
| User account creation | T1136 | high |
| WMI process creation | T1047 | high |
| PowerShell download cradle | T1105 | high |

The engine recognizes 20 such patterns in total, plus suspicious file paths (hidden files in `/tmp`, executables in `Temp`/`AppData`, Startup folder persistence) and suspicious registry keys (Run key persistence, Winlogon Shell modification, IFEO injection, service image path modification).

#### Commands

```bash
# Monitor a process execution
ciicerone blue-team edr monitor \
  --process "powershell.exe" \
  --cmd "powershell -enc SGVsbG8gV29ybGQ=" \
  --pid 1234 \
  --user "admin" \
  --parent "explorer.exe"

# View EDR statistics
ciicerone blue-team edr stats
```

Expected output for a suspicious process: `[HIGH] PowerShell encoded command — "Detected encoded PowerShell command execution (MITRE T1059)"`.

### 5.4 Alert Triage & Prioritization

The triage engine is your alert noise reduction tool. It scores alerts on a 0–100 scale, assigns priority levels (P1–P4), detects false positives, and recommends actions.

#### Priority Levels

| Priority | Score Range | Meaning | Action |
|----------|-------------|---------|--------|
| P1 | 70–100 | Critical — immediate response | Escalate to IR team. Initiate containment. |
| P2 | 50–69 | High — investigate within 1 hour | Analyze, determine scope, update ticket. |
| P3 | 30–49 | Medium — investigate within 8 hours | Review during shift, correlate with other alerts. |
| P4 | 0–29 | Low — investigate within 24 hours | Log for trend analysis, batch review. |

#### Triage Commands

```bash
# Triage a specific alert by ID
ciicerone blue-team triage evaluate --alert-id ALERT-001

# List recent triage results
ciicerone blue-team triage results --limit 20

# Run triage on all new alerts
ciicerone blue-team triage run
```

#### False Positive Detection

The triage engine automatically flags likely false positives based on:
- Known-good source IPs or internal asset lists
- Alert patterns that historically resulted in FP tags
- Confidence scoring below configurable threshold

#### Recommended Actions

Each triage result includes:
- A priority score (0–100)
- Recommended next step
- MITRE ATT&CK technique reference
- Relevant IR playbook link
- Suggested containment actions for P1 alerts

### 5.5 Incident Response

Incident response follows the **NIST 800-61** lifecycle with pre-built playbooks.

#### Supported Incident Types

| Type | Playbook | Typical Duration |
|------|----------|------------------|
| Intrusion | Preparation → Detection → Containment → Eradication → Recovery → Post-Incident | 1–7 days |
| Malware Infection | Isolation → Analysis → Eradication → Remediation | 4–24 hours |
| Phishing | Triage → User notification → Mail rule update → Block indicators | 1–4 hours |
| Data Breach | Containment → Investigation → Notification → Remediation | 1–30 days |
| DDoS | Detect → Mitigate → Verify → Document | 1–12 hours |

#### Incident Commands

```bash
# List all incidents
ciicerone blue-team incident list

# View incident details
ciicerone blue-team incident show --id INC-001

# Create a new incident
ciicerone blue-team incident create \
  --type malware \
  --severity high \
  --description "Suspicious PowerShell on DC-01"

# Update incident status
ciicerone blue-team incident update --id INC-001 --status containing

# Add evidence to an incident
ciicerone blue-team incident add-evidence --id INC-001 --file ./evidence.dump
```

#### NIST 800-61 Lifecycle

1. **Preparation** — Ensure tools, playbooks, and communication channels are ready
2. **Detection & Analysis** — Identify the incident, collect initial data, determine scope
3. **Containment, Eradication & Recovery** — Isolate affected systems, remove threats, restore services
4. **Post-Incident Activity** — Document lessons learned, update playbooks, generate report

### 5.6 Threat Hunting

The threat hunting module uses **MITRE ATT&CK** hypotheses to proactively search for threats in SIEM data.

#### Pre-Built Hypotheses

| ID | Hypothesis | MITRE Tactic | Source |
|----|------------|--------------|--------|
| H-001 | Lateral movement via RDP from non-admin workstations | Lateral Movement | SIEM |
| H-002 | PowerShell encoded command execution across multiple hosts | Execution | SIEM |
| H-003 | Suspicious service installations outside business hours | Persistence | SIEM + EDR |
| H-004 | Data staging on file servers before exfiltration | Collection | SIEM |
| H-005 | Pass-the-hash activity detected via network authentication | Lateral Movement | SIEM |
| H-006 | Unusual outbound DNS queries (possible exfiltration) | Exfiltration | SIEM |
| H-007 | Registry Run key modifications on domain controllers | Persistence | EDR |
| H-008 | Scheduled task creation on critical servers | Persistence | EDR |

#### Hunt Commands

```bash
# List all hypotheses
ciicerone blue-team hunt hypotheses

# Run a specific hunt
ciicerone blue-team hunt run --id H-001

# Run all hunts
ciicerone blue-team hunt run-all

# View hunt results
ciicerone blue-team hunt results --limit 50

# Generate a hunt report
ciicerone blue-team hunt report --format pdf
```

#### Hunt Workflow

1. Select a hypothesis based on current threat intelligence or coverage gaps
2. Run the hunt — queries SIEM and/or EDR data
3. Review results — suspicious hits are flagged with confidence scores
4. Escalate to incident response if confirmed
5. Document findings and update detection coverage

### 5.7 Log Analysis

The log analyzer parses and correlates logs from multiple sources simultaneously.

#### Supported Log Types

- Linux authentication logs (`/var/log/auth.log`)
- Syslog messages
- Windows Security Event Log (via EVTX parsing)
- Apache access logs
- Nginx access logs

#### Log Analysis Commands

```bash
# Analyze a log file
ciicerone blue-team logs analyze --file /var/log/auth.log --type linux-auth

# Correlate events across log sources
ciicerone blue-team logs correlate \
  --sources auth.log,apache-access.log \
  --timeframe 15m

# Search across parsed logs
ciicerone blue-team logs search --query "failed password"

# View log source statistics
ciicerone blue-team logs stats
```

#### Correlation Engine

The correlation engine links related events across different log sources using:
- **Time-based correlation** — events within a configurable window (default: 15 minutes)
- **IP-based correlation** — same source/destination IP across log types
- **User-based correlation** — same username across authentication and access logs
- **MITRE technique correlation** — events matching the same technique ID

### 5.8 Digital Forensics

The forensics module provides evidence collection, chain of custody tracking, and timeline reconstruction.

#### Forensics Commands

```bash
# Collect evidence from a system
ciicerone blue-team forensics collect \
  --target dc-01.internal \
  --artifacts memory,disk,logs

# Verify evidence integrity (SHA-256)
ciicerone blue-team forensics verify --file evidence.dump --hash

# Reconstruct incident timeline
ciicerone blue-team forensics timeline \
  --evidence ./collected/ \
  --start "2026-07-01T00:00:00Z"

# List all evidence items with chain of custody
ciicerone blue-team forensics evidence list

# Transfer evidence (secure copy)
ciicerone blue-team forensics evidence transfer \
  --id EVI-001 \
  --to analyst-workstation-02
```

#### Chain of Custody

Every evidence collection event records:
- Evidence ID and description
- Collector (analyst name/ID)
- Collection timestamp (UTC)
- Source host and artifact type
- SHA-256 hash at collection time
- Every transfer or access event with timestamps
- Current custodian and location

## Appendix A — Troubleshooting

| Symptom | Likely Cause | Solution |
|---------|--------------|----------|
| `SIEM client not initialized` | No SIEM configured | Set `SIEM_PLATFORM` env var or rely on simulator |
| `Authentication failed` | Invalid API token or expired Azure session | Check `SIEM_API_TOKEN` or run `az login` |
| `No results returned` | Query timeframe too narrow | Increase `-h` (hours) value |
| `Module not found` | Ciicerone not installed with all extras | Run `pip install -e ".[dev,test]"` |
| `Failed to connect to SIEM` | Network issue or wrong URL | Verify `SIEM_URL` and network connectivity |

## Appendix B — Quick Reference Card

```bash
# === First Day ===
ciicerone blue-team dashboard                          # System overview
ciicerone blue-team siem connect                       # Test SIEM
ciicerone blue-team --help                             # All commands

# === Daily Operations ===
ciicerone blue-team siem alerts -s critical -l 50     # Critical alerts
ciicerone blue-team triage run                         # Triage new alerts
ciicerone blue-team incident list                      # Open incidents
ciicerone blue-team hunt run-all                       # Run threat hunts

# === Investigation ===
ciicerone blue-team siem search -q "<IOC>" -h 24       # Search SIEM
ciicerone blue-team logs analyze -f <file> -t <type>   # Analyze logs
ciicerone blue-team edr monitor ...                     # Check EDR
ciicerone blue-team forensics collect -t <host> ...     # Collect evidence

# === Response ===
ciicerone blue-team incident create --type <type> ...  # Open incident
ciicerone blue-team incident update --id INC-001 ...   # Update status
ciicerone blue-team incident add-evidence --id ... ...  # Attach evidence
```
