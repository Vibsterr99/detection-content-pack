# ATT&CK Coverage Matrix

## Overview

This matrix maps the 10 detections in this pack to MITRE ATT&CK techniques. Each detection was built in a Wazuh lab, validated against safe simulations or Atomic Red Team tests, and documented with raw telemetry evidence.

## Techniques Covered

| ATT&CK ID | Technique Name | Detection | Telemetry Source | Validated |
|------------|---------------|-----------|-----------------|-----------|
| T1059.001 | Command and Scripting Interpreter: PowerShell | Encoded PowerShell Execution | Sysmon Event ID 1 | Atomic Red Team T1059.001-15 |
| T1059.001 / T1105 | PowerShell + Ingress Tool Transfer | PowerShell Download Cradle | Sysmon Event ID 1 | Manual iwr simulation |
| T1218 | System Binary Proxy Execution | Suspicious Parent-Child Process Chain | Sysmon Event ID 1 (ParentImage) | Manual wscript→PowerShell chain |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Scheduled Task Creation Via Schtasks | Sysmon Event ID 1 | Manual schtasks /Create |
| T1543.003 | Create or Modify System Process: Windows Service | Service Creation Via Sc.exe | Sysmon EID 1 + EID 13 + System 7045 | Manual sc.exe create |
| T1003.001 | OS Credential Dumping: LSASS Memory | LSASS Access Or Dump Attempt | Sysmon Event ID 10 | Atomic Red Team T1003.001-2 |
| T1136.001 / T1098 | Create Account: Local Account / Account Manipulation | Local Admin Account Creation Or Elevation | Windows Security 4720, 4732 | Manual net user + net localgroup |
| T1562.004 | Impair Defenses: Disable or Modify System Firewall | Firewall Disable Via Netsh | Sysmon Event ID 1 | Manual netsh advfirewall |
| T1110 | Brute Force | Repeated Failed Logons | Windows Security 4625 | Manual net use brute-force |
| T1098 | Account Manipulation (Cloud) | Suspicious IAM Privilege Change | AWS CloudTrail | Manual AWS CLI IAM simulation |

## Tactics Coverage

| Tactic | Techniques | Detection Count |
|--------|-----------|----------------|
| Execution | T1059.001 | 3 detections (#1, #2, #3) |
| Persistence | T1053.005, T1543.003, T1136.001 | 3 detections (#4, #5, #7) |
| Credential Access | T1003.001, T1110 | 2 detections (#6, #9) |
| Defense Evasion | T1218, T1562.004 | 2 detections (#3, #8) |
| Privilege Escalation | T1543.003, T1098 | 3 detections (#5, #7, #10) |

## Telemetry Layer Coverage

| Layer | Source | Detections Using It |
|-------|--------|-------------------|
| Endpoint - Process | Sysmon Event ID 1 (Process Create) | #1, #2, #3, #4, #5, #8 |
| Endpoint - Process Access | Sysmon Event ID 10 (ProcessAccess) | #6 |
| Endpoint - Registry | Sysmon Event ID 13 (Registry SetValue) | #5 (supplementary) |
| Endpoint - Authentication | Windows Security 4625 | #9 |
| Endpoint - Account Mgmt | Windows Security 4720, 4732 | #7 |
| Endpoint - Service Install | Windows System 7045 | #5 (supplementary) |
| Cloud - API Calls | AWS CloudTrail | #10 |
| Network - Flows | Suricata EVE JSON | Used in threat hunts |

## Gaps and Future Work

These tactics and techniques are not covered by the current detection pack. Several are addressed in the threat hunt portfolio (threat-hunt-notebooks repo).

| Gap | Reason | Addressed In |
|-----|--------|-------------|
| T1021 - Remote Services (Lateral Movement) | Requires multi-host correlation | Hunt H06 |
| T1071 - Application Layer Protocol (C2) | Requires sustained network monitoring | Hunt H03 |
| T1082 - System Information Discovery | Low priority, high noise | Not targeted |
| T1041 - Exfiltration Over C2 Channel | Requires DLP or proxy telemetry | Not in scope |
| T1486 - Data Encrypted for Impact (Ransomware) | Requires file system monitoring at scale | Not in scope |
