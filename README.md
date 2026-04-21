# Detection Content Pack

A detection engineering portfolio built on a Wazuh SIEM lab with Sysmon endpoint telemetry, Suricata network monitoring, and AWS CloudTrail cloud telemetry. Contains 10 ATT&CK-mapped Sigma detections covering endpoint process execution, persistence, credential access, defense evasion, and cloud privilege escalation — each validated against controlled simulations and documented with raw telemetry evidence and tuning decisions.

## Lab Architecture

```
┌─────────────────────────────────────────────────────┐
│                 Host Machine (Windows 11)            │
│            VirtualBox + sigma-cli + AWS CLI          │
└──────────────┬───────────────────────┬───────────────┘
               │                       │
    ┌──────────▼──────────┐ ┌─────────▼──────────┐
    │   SEC-LAB-01        │ │   WIN11-01          │
    │   Ubuntu 24.04      │ │   Windows 11        │
    │   192.168.56.10     │ │   192.168.56.21     │
    │                     │ │                     │
    │   Wazuh All-in-One  │ │   Wazuh Agent       │
    │   - Manager         │ │   Sysmon (v15.20)   │
    │   - Indexer          │ │   Atomic Red Team   │
    │   - Dashboard       │ │                     │
    │   Suricata (v7.0.3) │ │                     │
    └─────────────────────┘ └─────────────────────┘
                                    │
                         ┌─────────▼──────────┐
                         │   WIN11-02          │
                         │   Windows 11        │
                         │   192.168.56.22     │
                         │                     │
                         │   Wazuh Agent       │
                         │   (Brute-force      │
                         │    target only)     │
                         └─────────────────────┘
```

## Telemetry Sources

| Source | What It Captures | Detections |
|--------|-----------------|------------|
| Sysmon Event ID 1 | Process creation with full command line, parent process, hashes | 6 detections |
| Sysmon Event ID 10 | Process-to-process memory access (LSASS credential theft) | 1 detection |
| Windows Security Logs | Account creation, group changes, authentication failures | 2 detections |
| AWS CloudTrail | IAM API calls for privilege escalation | 1 detection |
| Suricata EVE JSON | Network flows, DNS, protocol analysis | Threat hunts |

## Detections (10 Sigma Rules)

| # | Detection | ATT&CK | Telemetry | Level |
|---|-----------|--------|-----------|-------|
| 1 | Encoded PowerShell Execution | T1059.001 | Sysmon EID 1 | High |
| 2 | PowerShell Download Cradle | T1059.001 / T1105 | Sysmon EID 1 | Medium |
| 3 | Suspicious Parent-Child Process Chain | T1218 | Sysmon EID 1 | High |
| 4 | Scheduled Task Creation | T1053.005 | Sysmon EID 1 | Medium |
| 5 | Malicious Service Creation | T1543.003 | Sysmon EID 1 + System 7045 | High |
| 6 | LSASS Access/Dump Attempt | T1003.001 | Sysmon EID 10 | Critical |
| 7 | Local Admin Account Creation | T1136.001 / T1098 | Security 4720, 4732 | High |
| 8 | Firewall Disable | T1562.004 | Sysmon EID 1 | High |
| 9 | Brute-Force Sign-In Sequence | T1110 | Security 4625 | Medium |
| 10 | Suspicious IAM Privilege Change | T1098 (Cloud) | AWS CloudTrail | Critical |

## Validation Approach

Every detection was validated using one of two methods:

- **Atomic Red Team** — used for Detection #1 (T1059.001 Test #15) and Detection #6 (T1003.001 Test #2)
- **Manual safe simulations** — controlled commands executed in the isolated lab for all other detections

For each detection, the repo contains: the Sigma rule, the sigma-cli generated KQL and SPL translations, a raw telemetry screenshot from Wazuh, a validation note documenting the test method and findings, and cleanup steps.

## Tuning Examples

**Detection #1 (Encoded PowerShell):** Original rule missed the `-E` flag (shortest PowerShell abbreviation for -EncodedCommand). Discovered during Atomic Red Team validation. Added `-E` variant to the rule.

**Detection #6 (LSASS):** Sysmon Event ID 10 was not being captured. SwiftOnSecurity config had ProcessAccess set to onmatch:include with no rules defined. Fixed by adding explicit LSASS targeting to the Sysmon XML configuration. The detection rule itself was correct — the telemetry pipeline was the gap.

## What Is Real vs What Is Generated

Honest disclosure per the authoring standards in this repo:

- **Real telemetry from a live platform:** All Wazuh screenshots, archive evidence, and Sysmon events come from actual simulations run on the lab VMs
- **Generated translations:** KQL and SPL files are sigma-cli outputs from the Sigma rules. They were not run against live Splunk or Sentinel instances
- **Real cloud evidence:** The CloudTrail detection was validated on a real AWS account using actual IAM API calls
- **Validation tool:** Atomic Red Team tests were run on the lab VM with real telemetry captured

## Repo Structure

```
detection-content-pack/
├── README.md
├── detections/
│   ├── sigma/          # 10 Sigma rules (source of truth)
│   ├── kql/            # 10 KQL conversions via sigma-cli
│   └── spl/            # 10 SPL conversions via sigma-cli
├── validation/
│   ├── atomic-tests-run/       # Validation notes per detection
│   ├── screenshots/            # Raw telemetry evidence
│   └── before-after-tuning/    # Tuning change documentation
├── dashboards/
│   ├── wazuh/                  # Wazuh dashboard screenshots
│   └── detection-health/       # Validation status tracking
├── coverage-map/
│   └── attack-coverage-matrix.md
└── docs/
    ├── telemetry-sources.md
    ├── false-positive-notes.md
    └── rule-authoring-standards.md
```

## Tools Used

- **SIEM:** Wazuh 4.14.4 (all-in-one deployment)
- **Endpoint telemetry:** Sysmon v15.20 with SwiftOnSecurity community config
- **Network telemetry:** Suricata 7.0.3 with Emerging Threats Open rules
- **Validation:** Atomic Red Team (invoke-atomicredteam PowerShell module)
- **Detection authoring:** Sigma YAML
- **Conversion:** sigma-cli 3.0.1 with splunk and kusto backends
- **Cloud:** AWS CloudTrail (free tier)

## What I Would Do Differently in Production

- Deploy Sysmon with a more comprehensive config that includes ProcessAccess rules from day one
- Set up a dedicated Suricata sensor on a network TAP instead of running it on the SIEM host
- Integrate CloudTrail with Wazuh's AWS module for real-time cloud detection instead of manual CLI verification
- Build correlation rules natively in the SIEM for threshold-based detections like brute-force
- Add response playbooks for each detection — what an analyst should do when the alert fires
