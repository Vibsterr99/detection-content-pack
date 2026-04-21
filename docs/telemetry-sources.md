# Telemetry Sources

## Lab Architecture

| Host | OS | IP | Role |
|------|----|----|------|
| SEC-LAB-01 | Ubuntu 24.04 | 192.168.56.10 | Wazuh all-in-one (manager + indexer + dashboard) + Suricata |
| WIN11-01 (WIN11-User01) | Windows 11 | 192.168.56.21 | Primary endpoint, Sysmon, Atomic Red Team |
| WIN11-02 (WIN11-User02) | Windows 11 | 192.168.56.22 | Secondary endpoint for brute-force and lateral movement |

## Endpoint Telemetry - Sysmon

Sysmon v15.20 installed on WIN11-01 with SwiftOnSecurity community configuration (sysmonconfig-export.xml). Sysmon provides granular endpoint telemetry that default Windows logging does not capture — full command lines, parent-child process relationships, network connections per process, file hashes, and process access events.

### Event IDs Used in This Pack

| Event ID | Name | What It Captures | Detections |
|----------|------|-----------------|------------|
| 1 | Process Create | Image path, full command line, parent image, parent command line, user, hashes, working directory | #1, #2, #3, #4, #5, #8 |
| 10 | Process Access | Source process accessing target process memory, granted access rights, call trace | #6 (LSASS) |
| 13 | Registry Value Set | Process writing to registry keys, target object, value written | #5 (service ImagePath) |

### Configuration Notes
- ProcessAccess (Event ID 10) required a manual config addition. SwiftOnSecurity's default config has ProcessAccess set to onmatch:include with no rules, meaning nothing is logged. Added explicit LSASS targeting:
  ```xml
  <ProcessAccess onmatch="include">
    <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
  </ProcessAccess>
  ```
- Sysmon logs are collected by the Wazuh agent via the eventchannel log format configured in ossec.conf on the Windows endpoints.

## Endpoint Telemetry - Windows Security Logs

Windows Security event logs are collected by the Wazuh agent by default. No additional configuration needed.

| Event ID | Name | What It Captures | Detections |
|----------|------|-----------------|------------|
| 4625 | Account Failed to Log On | Source IP, target username, failure reason, logon type, authentication package | #9 |
| 4720 | User Account Created | New account name, creator account, domain | #7 |
| 4732 | Member Added to Security-Enabled Local Group | Member SID, target group (e.g., Administrators), actor account | #7 |

## Endpoint Telemetry - Windows System Logs

| Event ID | Name | What It Captures | Detections |
|----------|------|-----------------|------------|
| 7045 | Service Installed | Service name, image path, service type, start type, account | #5 (supplementary) |

## Endpoint Telemetry - Windows Configuration Change Monitor

Discovered during Detection #8 (Firewall Disable). The Microsoft-Windows-Configuration-Change-Monitor provider tracks security configuration changes and provides a multi-level parent process chain. This is a bonus telemetry source beyond Sysmon.

## Network Telemetry - Suricata

Suricata v7.0.3 installed on SEC-LAB-01, listening on enp0s8 (host-only network adapter). Captures all traffic on the 192.168.56.0/24 lab network.

- 49,675 Emerging Threats Open rules loaded
- EVE JSON output at /var/log/suricata/eve.json
- Wazuh reads EVE JSON as a structured log source
- Captures flow events (source/dest IP, ports, bytes, protocol, timing) and protocol-specific events (DNS, HTTP, TLS)
- Used primarily in threat hunt H03 (beaconing analysis)

## Cloud Telemetry - AWS CloudTrail

AWS CloudTrail management events are enabled by default on all AWS accounts. CloudTrail logs every API call with the actor identity, source IP, timestamp, and request parameters.

- Events can take up to 15-20 minutes to appear in the CloudTrail console Event History
- Real-time detection requires integrating CloudTrail with a SIEM
- IAM events are global (not region-specific) but the console filters by region
- Used for Detection #10 (IAM privilege escalation)

## Wazuh Configuration Notes

- logall and logall_json enabled in /var/ossec/etc/ossec.conf to capture all events in archives, not just those matching built-in rules
- log_alert_level set to 1 to capture low-level events in the dashboard
- Without these changes, several detections (#4, #6, #8) would only have been visible in archives, not the dashboard
