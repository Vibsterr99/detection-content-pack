# Scheduled Task Creation Via Schtasks - Validation Note

## Detection
Title: Scheduled Task Creation Via Schtasks
ATT&CK: T1053.005 - Scheduled Task

## Lab Host
WIN11-User01 (192.168.56.21)

## Validation Method
Manual simulation - created scheduled task using schtasks.exe

## Command Executed
schtasks /Create /SC ONCE /TN LabTask1 /TR "cmd.exe /c echo task_test > C:\Temp\task_test.txt" /ST 23:59 /F

## Raw Telemetry Confirmed
Sysmon Event ID 1 in Wazuh archives showing schtasks.exe with /Create /SC ONCE /TN /TR flags.

## Tuning Change
None

## Cleanup
schtasks /Delete /TN LabTask1 /F

## Screenshots
scheduled_task_creation_raw_event.png