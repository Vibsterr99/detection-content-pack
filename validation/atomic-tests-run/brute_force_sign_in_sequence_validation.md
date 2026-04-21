# Repeated Failed Logons Possible Brute Force - Validation Note

## Detection
Title: Repeated Failed Logons Possible Brute Force
ATT&CK: T1110 - Brute Force

## Lab Hosts
- Attacker: WIN11-User01 (192.168.56.21)
- Target: WIN11-User02 (192.168.56.22)

## Validation Method
Manual simulation - repeated failed network authentication from WIN11-01 
against WIN11-02's Administrator account using net use with wrong password

## Command Executed (on WIN11-01)
1..8 | ForEach-Object {
    cmd /c "net use \\192.168.56.22\IPC$ /user:WIN11-02\Administrator WrongPassword!123"
    cmd /c "net use \\192.168.56.22\IPC$ /delete"
}

## Challenges Encountered
1. Administrator account on WIN11-02 locked out after initial attempts — 
   Windows default lockout policy is aggressive for brute-force simulation
2. Fixed by disabling lockout threshold: net accounts /lockoutthreshold:0
3. Enrolling WIN11-02 agent had issues — duplicate agent name rejection 
   required removing old agent entry and re-enrolling with clean keys

## Raw Telemetry Confirmed
Windows Security Event ID 4625 captured in Wazuh dashboard (Rule 60122, Level 5):
- Source IP: 192.168.56.21 (WIN11-01)
- Target Username: Administrator
- Target Domain: WIN11-02
- Logon Type: 3 (Network)
- Authentication: NTLM
- Failure Status: 0xC000006D (unknown username or bad password)
- Sub Status: 0xC000006A (specifically bad password)
- rule.firedtimes: 12 (multiple failed attempts captured)

## Key Learning
- This is the first CORRELATION detection — single failed logon is noise, 
  multiple failures from same source in short window is the signal
- Sigma correlation syntax (count/groupby/timeframe) is not universally 
  supported by all conversion backends — platform-specific implementation 
  may be needed for Splunk correlation searches or Sentinel analytics rules
- Wazuh built-in rule 60122 catches individual failures but doesn't 
  correlate them into a brute-force pattern — custom detection adds this
- Required two VMs for first time: attacker (WIN11-01) → victim (WIN11-02)
- Account lockout policies in real environments affect brute-force testing
- Logon Type 3 (network) vs Type 2 (interactive) matters for understanding 
  the attack vector

## Tuning Change
None - first version matched correctly.

## Cleanup
No cleanup required - failed logons don't leave persistent artifacts.
WIN11-02 can be shut down after validation to free up RAM.

## Screenshots
brute_force_4625_events.png
brute_force_4625_detail.png