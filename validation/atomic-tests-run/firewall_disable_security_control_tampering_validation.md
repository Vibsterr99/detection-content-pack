# Firewall Disable Via Netsh - Validation Note

## Detection
Title: Firewall Disable Via Netsh
ATT&CK: T1562.004 - Impair Defenses: Disable or Modify System Firewall

## Lab Host
WIN11-User01 (192.168.56.21)

## Validation Method
Manual simulation - disabled and immediately re-enabled Windows Firewall

## Commands Executed
netsh advfirewall set allprofiles state off
netsh advfirewall set allprofiles state on

## Raw Telemetry Confirmed
Event captured in Wazuh archives from two sources:
1. Windows Configuration Change Monitor (System channel) - captured command line 
   "netsh.exe advfirewall set allprofiles state on" with full process chain: 
   explorer.exe → powershell.exe → netsh.exe
2. Sysmon Event ID 1 (if captured) - process creation for netsh.exe

Interesting finding: The Configuration Change Monitor event provided richer 
context than expected, including parent process chain three levels deep 
(parent Process 1, 2, 3).

## Key Learning
- Event didn't appear in Wazuh dashboard alerts but was captured in archives
- Windows has a dedicated Configuration Change Monitor that tracks security 
  setting modifications — this is a separate telemetry source beyond Sysmon
- The Sigma rule targets Sysmon Event ID 1 process creation which is the 
  standard approach, but the Configuration Change Monitor provides additional 
  detection coverage

## Tuning Change
None - rule uses |contains|all with 'advfirewall' AND 'state off' which 
specifically targets firewall disable, not enable or other netsh operations.

## Cleanup
Second command (netsh advfirewall set allprofiles state on) immediately 
restored the firewall. Verified firewall is active.

## Screenshots
firewall_disable_archive_evidence.png