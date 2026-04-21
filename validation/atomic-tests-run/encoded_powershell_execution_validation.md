# Encoded PowerShell Execution - Validation Note

## Detection
Title: Encoded PowerShell Execution
ATT&CK: T1059.001 - PowerShell

## Lab Host
WIN11-User01 (192.168.56.21)

## Validation Method
Atomic Red Team T1059.001 Test #15 - ATHPowerShellCommandLineParameter -EncodedCommand parameter variations

## Raw Telemetry Confirmed
Sysmon Event ID 1 in Wazuh Threat Hunting showing powershell.exe with -E flag and Base64 encoded payload.

## Tuning Change
Original rule matched: -EncodedCommand, -encodedcommand, -enc
After validation added: -E (shortest PowerShell abbreviation for -EncodedCommand)
Reason: Atomic test used -E flag which bypassed the original rule.

## Cleanup
Invoke-AtomicTest T1059.001 -TestNumbers 15 -Cleanup executed.

## Screenshots
- encoded_powershell_execution_raw_event.png