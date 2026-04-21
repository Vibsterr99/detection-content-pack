# Detection Validation Status

## Summary

| Metric | Count |
|--------|-------|
| Sigma rules authored | 10 |
| KQL conversions generated | 10 |
| SPL conversions generated | 10 |
| Atomic Red Team validations | 2 (T1059.001-15, T1003.001-2) |
| Manual simulation validations | 8 |
| Raw telemetry screenshots saved | 15 |
| Tuning changes documented | 2 |
| Cleanup steps documented | 10 |

## Per-Detection Status

| # | Detection | Sigma | KQL | SPL | Validation Method | Tuned | Screenshot | Cleanup |
|---|-----------|-------|-----|-----|-------------------|-------|------------|---------|
| 1 | Encoded PowerShell | Yes | Yes | Yes | Atomic T1059.001-15 | Yes - added -E flag after Atomic test used short form | Yes | Yes |
| 2 | Download Cradle | Yes | Yes | Yes | Manual iwr to example.com | No change needed | Yes | Yes |
| 3 | Parent-Child Chain | Yes | Yes | Yes | Manual wscript launching PowerShell via .vbs | No change needed | Yes | Yes - deleted temp .vbs |
| 4 | Scheduled Task | Yes | Yes | Yes | Manual schtasks /Create | No change needed | Yes | Yes - schtasks /Delete |
| 5 | Service Creation | Yes | Yes | Yes | Manual sc.exe create | No change needed | Yes | Yes - sc.exe delete |
| 6 | LSASS Access | Yes | Yes | Yes | Atomic T1003.001-2 (comsvcs.dll) | Yes - fixed Sysmon ProcessAccess config | Yes | Yes - Atomic cleanup |
| 7 | Local Admin Creation | Yes | Yes | Yes | Manual net user + net localgroup | No change needed | Yes | Yes - net user /delete |
| 8 | Firewall Disable | Yes | Yes | Yes | Manual netsh advfirewall | No change needed | Yes | Yes - re-enabled immediately |
| 9 | Brute-Force | Yes | Yes | Yes | Manual net use with wrong password (8 attempts) | No change needed | Yes | No cleanup needed |
| 10 | Cloud IAM | Yes | Yes | Yes | AWS CLI create-user + attach-user-policy | No change needed | Yes | Yes - detach + delete user |

## Telemetry Sources Validated

| Source | Status | Detections Using It | Notes |
|--------|--------|-------------------|-------|
| Sysmon Event ID 1 (Process Create) | Active | #1, #2, #3, #4, #5, #8 | Core telemetry, SwiftOnSecurity config |
| Sysmon Event ID 10 (Process Access) | Active (after fix) | #6 | Required manual config addition for LSASS targeting |
| Sysmon Event ID 13 (Registry SetValue) | Active | #5 (supplementary) | Captured service registry write |
| Windows Security 4625 | Active | #9 | Failed logon, appeared in dashboard |
| Windows Security 4720 | Active | #7 | Account creation, appeared in dashboard |
| Windows Security 4732 | Active | #7 | Group membership change, Level 12 alert |
| Windows System 7045 | Active | #5 (supplementary) | Service installation, appeared in dashboard |
| Windows Config Change Monitor | Active | #8 (supplementary) | Unexpected bonus source for firewall changes |
| AWS CloudTrail | Active | #10 | 3+ hour delay to console, CLI verification faster |
| Suricata EVE JSON | Active | Hunts | 49,675 ET Open rules loaded, flow events captured |

## Issues Encountered and Resolved

| Detection | Issue | Resolution |
|-----------|-------|------------|
| #4 Scheduled Task | Events not appearing in Wazuh dashboard | Enabled logall/logall_json in ossec.conf, lowered log_alert_level to 1 |
| #6 LSASS | Sysmon Event ID 10 not being captured | SwiftOnSecurity config had empty ProcessAccess include rules; added explicit LSASS target |
| #6 LSASS | Atomic test blocked by Defender | Temporarily disabled real-time monitoring |
| #9 Brute-Force | Account lockout after initial attempts | Disabled lockout threshold on target VM |
| #9 Brute-Force | WIN11-02 agent enrollment failed | Duplicate agent name; removed old entry and re-enrolled |
| #9 Brute-Force | Sigma correlation syntax unsupported | Wrote base Sigma rule + manual SPL/KQL correlation queries |
| #10 Cloud IAM | CloudTrail events delayed 3+ hours | Used CLI verification and waited for console |
