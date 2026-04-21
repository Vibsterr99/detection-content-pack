# LSASS Access Or Dump Attempt - Validation Note

## Detection
Title: LSASS Access Or Dump Attempt
ATT&CK: T1003.001 - OS Credential Dumping: LSASS Memory

## Lab Host
WIN11-User01 (192.168.56.21)

## Validation Method
Atomic Red Team T1003.001 Test #2 - Dump LSASS.exe Memory using comsvcs.dll

## Command Executed
Invoke-AtomicTest T1003.001 -TestNumbers 2

## Challenges Encountered
1. Initial Atomic tests failed with "Access is denied" - required disabling 
   Windows Defender real-time protection (Set-MpPreference -DisableRealtimeMonitoring $true)
2. Sysmon Event ID 10 (ProcessAccess) was not being captured - SwiftOnSecurity 
   config had ProcessAccess set to onmatch:include with NO rules defined, 
   meaning nothing was logged
3. Fixed by adding explicit LSASS targeting rule to sysmonconfig-export.xml:
   <ProcessAccess onmatch="include">
     <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
   </ProcessAccess>
4. Events confirmed in Wazuh archives but not in dashboard alerts - Event ID 10 
   has no matching built-in Wazuh rule at sufficient alert level

## Raw Telemetry Confirmed
Sysmon Event ID 10 in Wazuh archives showing:
- TargetImage: C:\WINDOWS\system32\lsass.exe
- SourceImage: C:\WINDOWS\system32\svchost.exe
- GrantedAccess: 0x2000
- Evidence retrieved via: sudo grep -i "lsass" /var/ossec/logs/archives/archives.json

## Tuning Change
None on the Sigma rule itself. The fix was in Sysmon configuration - enabling 
ProcessAccess logging for LSASS. This is a critical lesson: detection rules are 
only as good as the telemetry feeding them.

## Cleanup
Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
Set-MpPreference -DisableRealtimeMonitoring $false

## Screenshots
lsass_access_dump_attempt_archive_evidence.png