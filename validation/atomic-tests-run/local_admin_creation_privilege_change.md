# Local Admin Account Creation Or Elevation - Validation Note

## Detection
Title: Local Admin Account Creation Or Elevation
ATT&CK: T1136.001 - Create Account: Local Account / T1098 - Account Manipulation

## Lab Host
WIN11-User01 (192.168.56.21)

## Validation Method
Manual simulation - created local account and elevated to administrators group

## Commands Executed
net user labadmin Passw0rd!123 /add
net localgroup administrators labadmin /add

## Raw Telemetry Confirmed
- Windows Security Event ID 4732 confirmed in Wazuh dashboard (Rule 60154, Level 12)
  - Subject: user1 performed the action
  - Target Group: Administrators (SID S-1-5-32-544)
  - Member SID: S-1-5-21-3765701342-2454541562-800571704-1002 (labadmin)
  - Channel: Security
- Windows Security Event ID 4720 also captured (Rule 60109, Level 8) for account creation
- Event ID 4732 appeared at Level 12 in Wazuh dashboard — unlike previous detections 
  that only appeared in archives, this one has a matching built-in Wazuh rule

## Key Learning
- This is the first detection using Windows Security logs instead of Sysmon
- Wazuh built-in rule 60154 already catches admin group changes at level 12
- However, the built-in rule fires on ALL group changes — the custom Sigma rule 
  specifically targets the security-relevant Event IDs (4720, 4728, 4732, 4756)
- The condition uses OR logic because either account creation or group elevation 
  alone warrants investigation

## Tuning Change
None - first version matched correctly.

## Cleanup
net localgroup administrators labadmin /delete
net user labadmin /delete

## Screenshots
local_admin_creation_privilege_change_dashboard.png