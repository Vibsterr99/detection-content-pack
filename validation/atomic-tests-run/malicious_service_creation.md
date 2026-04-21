# Service Creation Via Sc.exe - Validation Note

## Detection
Title: Service Creation Via Sc.exe
ATT&CK: T1543.003 - Create or Modify System Process: Windows Service

## Lab Host
WIN11-User01 (192.168.56.21)

## Validation Method
Manual simulation - created a test service using sc.exe and verified telemetry from three sources

## Command Executed
sc.exe create LabService binPath= "C:\Windows\System32\cmd.exe /c echo service_test" start= demand

## Raw Telemetry Confirmed
Three separate telemetry sources captured this single action:

1. Sysmon Event ID 1 (Process Create) - sc.exe with full command line showing create, binPath, and start flags. Found in Wazuh archives.

2. Sysmon Event ID 13 (Registry SetValue) - services.exe writing to HKLM\System\CurrentControlSet\Services\LabService\ImagePath with value "C:\Windows\System32\cmd.exe /c echo service_test". Wazuh rule 92307.

3. Windows System Event ID 7045 - Service Control Manager confirming service installation with serviceName=LabService, serviceType=user mode service, startType=demand start. Wazuh rule 61138.

## Key Learning
- One attacker action produced three different telemetry events across different log sources
- Sysmon EID 1 shows the command that was run (the action)
- Sysmon EID 13 shows the registry change (the system effect)
- System 7045 shows the service installation confirmation (the result)
- Wazuh built-in rule 61138 caught the 7045 event but fires on ALL new services, not just suspicious ones
- Custom Sigma rule adds specificity by matching sc.exe with create + binPath + start together

## Tuning Change
None - first version matched correctly.

## Cleanup
sc.exe delete LabService

## Screenshots
malicious_service_creation.png
